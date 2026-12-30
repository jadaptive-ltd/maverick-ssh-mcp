// SPDX-License-Identifier: Apache-2.0
package com.jadaptive.relay;

import java.net.URI;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.interfaces.ECPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.time.Duration;
import java.util.*;
import java.util.function.Predicate;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import com.google.zxing.*;
import com.google.zxing.common.BitMatrix;
import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.*;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.util.JSONObjectUtils;
import static java.nio.charset.StandardCharsets.UTF_8;

/** One v2 source identity. Supply a trusted origin and store keys and pins privately. */
public final class RelaySource {
    public enum Grant { approval, input, both }
    public record Peer(String sign, String box) {}
    public record Channel(String origin, Peer owner, String id, Peer recipient, Grant grant) {}
    public record Identity(ECKey signing, ECKey encryption) {
        public static Identity generate() throws JOSEException {
            return new Identity(new ECKeyGenerator(Curve.P_256).generate(),
                                new ECKeyGenerator(Curve.P_256).generate());
        }
        @Override public String toString() { return "Relay identity"; }
    }
    public static final class Offer {
        private final String id, raw, ticket, secret;
        private final Grant grant;
        private final long expires;
        private boolean consumed;

        private Offer(String id, String raw, String ticket, String secret, Grant grant, long expires) {
            this.id=id; this.raw=raw; this.ticket=ticket; this.secret=secret;
            this.grant=grant; this.expires=expires;
        }
        /** Encode locally and display only on a trusted screen. */
        public String payload() { return "sr2:"+raw+":"+ticket+":"+secret; }
        /** Private fragment for the trusted relay pairing page. Never log this value. */
        public String browserFragment() { return ticket+"."+secret; }
        public BitMatrix qr(int pixels) throws WriterException {
            return new MultiFormatWriter().encode(payload(),BarcodeFormat.QR_CODE,pixels,pixels);
        }
    }
    public static final class Request {
        private final Channel channel;
        private final String id;
        private final Grant kind;
        private final boolean form;
        private final long expires;
        private boolean done;
        private Request(Channel channel,String id,Grant kind,long expires,boolean form) {
            this.form=form;
            this.channel=channel; this.id=id; this.kind=kind; this.expires=expires;
        }
    }
    public static final class Answer {
        private final Object value;
        private Answer(Object value) { this.value=value; }
        public boolean cancelled() { return value == null; }
        public boolean approved() { return Boolean.TRUE.equals(value); }
        public Map<?,?> form() { return RelayForms.response(value); }
        public String decision() { return RelayForms.decision(value); }
        public String input() { return (String)value; }
    }

    private static final SecureRandom random = new SecureRandom();
    private final HttpClient http;
    private final String origin;
    private final Identity identity;
    private final Peer me;
    private final Set<String> revoked = new HashSet<>();

    private final String tlsLeaf;

    public RelaySource(URI origin, Identity identity) throws JOSEException {
        this(origin,identity,null);
    }

    /** Optional operator-provided private TLS leaf. Its DER is signed into the offer. */
    public RelaySource(URI origin, Identity identity, java.security.cert.X509Certificate leaf) throws JOSEException {
        require("https".equals(origin.getScheme()) && origin.getHost()!=null && origin.getUserInfo()==null &&
            origin.getRawPath().isEmpty() && origin.getQuery()==null && origin.getFragment()==null);
        this.origin=origin.toString();
        this.identity=identity;
        me=new Peer(b64(identity.signing.toECPublicKey().getEncoded()),b64(identity.encryption.toECPublicKey().getEncoded()));
        require(!me.sign.equals(me.box) && identity.signing.isPrivate() && identity.encryption.isPrivate()
            && Curve.P_256.equals(identity.signing.getCurve()) && Curve.P_256.equals(identity.encryption.getCurve()));
        var builder=HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).followRedirects(HttpClient.Redirect.NEVER);
        try {
            if (leaf!=null) {
                leaf.checkValidity();
                leaf.verify(leaf.getPublicKey());
                require(leaf.getBasicConstraints()<0 && leaf.getEncoded().length<=900);
                var store=KeyStore.getInstance(KeyStore.getDefaultType());
                store.load(null,null);
                store.setCertificateEntry("relay",leaf);
                var factory=javax.net.ssl.TrustManagerFactory.getInstance(javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm());
                factory.init(store);
                var ssl=javax.net.ssl.SSLContext.getInstance("TLS");
                ssl.init(null,factory.getTrustManagers(),null);
                builder.sslContext(ssl);
            }
            tlsLeaf=leaf==null ? null : b64(leaf.getEncoded());
        } catch (GeneralSecurityException | java.io.IOException e) {
            throw new JOSEException("Invalid relay certificate",e);
        }
        http=builder.build();
    }

    private static void require(boolean valid) {
        if (!valid) throw new IllegalStateException("Invalid, expired or untrusted relay operation");
    }
    private static String b64(byte[] data) { return Base64.getUrlEncoder().withoutPadding().encodeToString(data); }
    private static String nonce() { byte[] bytes=new byte[32]; random.nextBytes(bytes); return b64(bytes); }
    private static String hash(String s) throws Exception { return b64(MessageDigest.getInstance("SHA-256").digest(s.getBytes(UTF_8))); }
    private static ECPublicKey key(String s) throws Exception {
        var result=(ECPublicKey)KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(Base64.getUrlDecoder().decode(s)));
        require(Curve.P_256.equals(Curve.forECParameterSpec(result.getParams())) && b64(result.getEncoded()).equals(s));
        return result;
    }
    private static long now() { return System.currentTimeMillis(); }
    private String sign(String op,Map<String,Object> fields) throws Exception {
        var data=new HashMap<String,Object>(Map.of("v",2,"origin",origin,"role","source","op",op,
            "sign",me.sign,"box",me.box,"id",nonce(),"exp",now()+60000));
        data.putAll(fields);
        var packet=new JWSObject(new JWSHeader.Builder(JWSAlgorithm.ES256).type(new JOSEObjectType("sr2+jws")).build(),new Payload(data));
        packet.sign(new ECDSASigner(identity.signing));
        return packet.serialize();
    }
    private Map<String,Object> send(String packet) throws Exception {
        var request=HttpRequest.newBuilder(URI.create(origin+"/api/v2/secure-relay"))
            .timeout(Duration.ofSeconds(10)).header("Content-Type","application/json")
            .POST(HttpRequest.BodyPublishers.ofString(JSONObjectUtils.toJSONString(Map.of("packet",packet)))).build();
        var response=http.send(request,HttpResponse.BodyHandlers.ofString());
        if (response.statusCode()!=200) throw new java.io.IOException("Relay HTTP "+response.statusCode());
        return JSONObjectUtils.parse(response.body(),22000);
    }
    private Map<String,Object> call(String op,Map<String,Object> data) throws Exception {
        return send(sign(op,data));
    }
    private Map<String,Object> verified(String raw,String op,String channel,long exp,Peer expected) throws Exception {
        require(raw!=null && raw.length()<=15000);
        var msg=JWSObject.parse(raw);
        var p=msg.getPayload().toJSONObject();
        var peer=new Peer((String)p.get("sign"),(String)p.get("box"));
        require((expected==null || expected.equals(peer)) && !peer.sign.equals(peer.box));
        key(peer.box);
        require(JWSAlgorithm.ES256.equals(msg.getHeader().getAlgorithm()) &&
            new JOSEObjectType("sr2+jws").equals(msg.getHeader().getType()) &&
            msg.getHeader().getIncludedParams().equals(Set.of("alg","typ")) &&
            msg.verify(new ECDSAVerifier(key(peer.sign))));
        require("2".equals(String.valueOf(p.get("v"))) && origin.equals(p.get("origin")) &&
            "recipient".equals(p.get("role")) && op.equals(p.get("op")) && channel.equals(p.get("channel")) &&
            Long.toString(exp).equals(String.valueOf(p.get("exp"))) && exp>now() &&
            ((String)p.get("id")).matches("[A-Za-z0-9_-]{43}"));
        return p;
    }
    public Peer publicKeys() { return me; }
    public void registerManaged() throws Exception { call("register",Map.of()); }
    /** Only accept a channel and keys obtained directly from the trusted directory. */
    public synchronized Channel bind(String id,Peer recipient) throws Exception {
        require(id.matches("[A-Za-z0-9_-]{43}") && !revoked.contains(id));
        key(recipient.sign);
        key(recipient.box);
        require(!recipient.sign.equals(recipient.box) && !recipient.sign.equals(me.sign));
        call("bind",Map.of("channel",id,"peer",recipient.sign));
        return new Channel(origin,me,id,recipient,Grant.both);
    }
    public void register(String invitation) throws Exception {
        call("register",Map.of("token",invitation));
    }
    public Offer offer(Grant grant) throws Exception { return offer(grant,false); }
    public Offer offer(Grant grant,boolean displayInBrowser) throws Exception {
        String id=nonce(), ticket=nonce();
        long exp=now()+120000;
        var fields=new HashMap<String,Object>(Map.of("id",id,"grant",grant.name(),"exp",exp,"commit",hash(ticket)));
        if (tlsLeaf!=null) fields.put("tlsLeaf",tlsLeaf);
        if (displayInBrowser) fields.put("browser",true);
        var raw=sign("offer",fields);
        send(raw);
        return new Offer(id,raw,ticket,nonce(),grant,exp);
    }
    public synchronized Channel confirm(Offer offer,Predicate<Peer> consent) throws Exception {
        require(!offer.consumed && offer.expires>now());
        String raw=(String)call("inspect",Map.of("channel",offer.id)).get("packet");
        var p=verified(raw,"claim",offer.id,offer.expires,null);
        var peer=new Peer((String)p.get("sign"),(String)p.get("box"));
        String digest=hash(offer.raw);
        require(digest.equals(p.get("offerHash")) && offer.ticket.equals(p.get("ticket")));
        var mac=Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(Base64.getUrlDecoder().decode(offer.secret),"HmacSHA256"));
        byte[] proof=mac.doFinal(String.join("\n","sr2",digest,"recipient",peer.sign,peer.box,(String)p.get("id")).getBytes(UTF_8));
        require(MessageDigest.isEqual(proof,Base64.getUrlDecoder().decode((String)p.get("proof"))) && consent.test(peer));
        offer.consumed=true;
        call("confirm",Map.of("channel",offer.id,"claimHash",hash(raw),"exp",offer.expires));
        return new Channel(origin,me,offer.id,peer,offer.grant);
    }
    private void check(Channel c) {
        require(me.equals(c.owner) && origin.equals(c.origin) && !revoked.contains(c.id));
    }
    public Request form(Channel c,String prompt,Map<String,?> wizard) throws Exception {
        return form(c,prompt,wizard,Long.MAX_VALUE);
    }
    /** The caller's absolute UTC deadline (milliseconds) can only shorten the five-minute lifetime. */
    public Request form(Channel c,String prompt,Map<String,?> wizard,long deadline) throws Exception {
        require(RelayForms.VERSION.equals(wizard.get("schema")));
        boolean command=RelayForms.commandReview().equals(wizard);
        require(command || (wizard.size()==2 && wizard.get("pages") instanceof java.util.List<?> pages &&
                !pages.isEmpty() && pages.size()<=12));
        return request(c,command?Grant.approval:Grant.input,prompt,wizard,deadline);
    }
    public Request request(Channel c,Grant kind,String prompt,long deadline) throws Exception {
        require(kind==Grant.input || kind==Grant.approval);
        return request(c,kind,prompt,null,deadline);
    }
    private synchronized Request request(Channel c,Grant kind,String prompt,Map<String,?> wizard,long deadline) throws Exception {
        check(c);
        require(c.grant==Grant.both || c.grant==kind);
        var encrypted=new JWEObject(new JWEHeader.Builder(JWEAlgorithm.ECDH_ES,EncryptionMethod.A256GCM).build(),
            new Payload(wizard==null ? Map.of("prompt",prompt) : Map.of("prompt",prompt,"wizard",wizard)));
        encrypted.encrypt(new ECDHEncrypter(key(c.recipient.box)));
        long start=now();
        require(deadline>start);
        Request r=new Request(c,nonce(),kind,Math.min(deadline,start+Duration.ofMinutes(5).toMillis()),wizard!=null);
        call("request",Map.of("id",r.id,"channel",c.id,"exp",r.expires,"kind",kind.name(),"data",encrypted.serialize()));
        return r;
    }
    public Request approval(Channel c,String prompt) throws Exception { return request(c,Grant.approval,prompt,Long.MAX_VALUE); }
    public Request input(Channel c,String prompt) throws Exception { return request(c,Grant.input,prompt,Long.MAX_VALUE); }

    public synchronized Optional<Answer> result(Request r) throws Exception {
        check(r.channel);
        require(!r.done && now()<r.expires);
        String raw=(String)call("result",Map.of("channel",r.channel.id,"request",r.id)).get("packet");
        if (raw==null) return Optional.empty();
        var p=verified(raw,"respond",r.channel.id,r.expires,r.channel.recipient);
        require(r.id.equals(p.get("request")));
        var jwe=JWEObject.parse((String)p.get("data"));
        require(JWEAlgorithm.ECDH_ES.equals(jwe.getHeader().getAlgorithm()) &&
            EncryptionMethod.A256GCM.equals(jwe.getHeader().getEncryptionMethod()) &&
            jwe.getHeader().getCompressionAlgorithm()==null);
        jwe.decrypt(new ECDHDecrypter(identity.encryption));
        var body=jwe.getPayload().toJSONObject();
        Object value=body.get("value");
        require(body.containsKey("value"));
        if (value!=null && r.form) {
            if (r.kind==Grant.approval) RelayForms.decision(value);
            else RelayForms.response(value);
        } else if(value!=null) require(r.kind==Grant.approval ? value instanceof Boolean : value instanceof String);
        r.done=true;
        return Optional.of(new Answer(value));
    }
    public synchronized void cancel(Request r) throws Exception {
        check(r.channel);
        require(!r.done);
        r.done=true;
        call("cancel",Map.of("channel",r.channel.id,"request",r.id));
    }
    /** Also delete the stored Channel in the calling application's durable storage. */
    public synchronized void revoke(Channel c) throws Exception {
        require(me.equals(c.owner) && origin.equals(c.origin));
        revoked.add(c.id);
        call("revoke",Map.of("channel",c.id));
    }
}
