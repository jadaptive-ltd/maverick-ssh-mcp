package com.jadaptive.mcp;

import com.jadaptive.relay.RelaySource;
import com.nimbusds.jose.jwk.ECKey;
import picocli.CommandLine.Option;
import java.awt.image.BufferedImage;
import java.io.*;
import java.net.URI;
import java.nio.file.*;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.*;
import javax.imageio.ImageIO;

final class SecureRelayOptions {
    @Option(names="--secure-relay", description="Use the paired Secure Relay phone for this single-operator server")
    boolean enabled;
    @Option(names="--secure-relay-url", description="HTTPS control origin for enrolment")
    String url;
    @Option(names="--secure-relay-state", description="Private relay state directory")
    Path directory;
    @Option(names="--secure-relay-cert", description="Self-signed TLS server certificate for initial enrolment")
    Path certificate;
    @Option(names="--secure-relay-register", description="Enrol this source with a one-use invitation from stdin and exit")
    boolean register;
    @Option(names="--secure-relay-pair", description="Display a private QR code and confirm a phone")
    boolean pair;
    @Option(names="--secure-relay-pair-browser", description="Display a temporary pairing link on a trusted shared-host relay")
    boolean browserPair;
    @Option(names="--secure-relay-status", description="Show local pairing status")
    boolean status;
    @Option(names="--secure-relay-unpair", description="Revoke this channel and remove the phone")
    boolean unpair;
    @Option(names="--secure-relay-test", description="Send a harmless phone approval and exit")
    boolean test;

    private RelaySource source;
    private RelaySource.Channel channel;
    private X509Certificate leaf;

    boolean configure(Path home) throws Exception {
        String e = System.getenv("MAVERICK_SECURE_RELAY");
        if (e!=null && !List.of("true","false").contains(e)) throw new IOException("Expected MAVERICK_SECURE_RELAY=true or false");
        enabled |= Boolean.parseBoolean(e) || "secure-relay-v2".equals(System.getenv("MAVERICK_AUTH_INTERACTION_PROVIDER"));
        if (browserPair && pair) throw new IOException("Choose one pairing method");
        pair |= browserPair;
        int operations = (register?1:0)+(pair?1:0)+(status?1:0)+(unpair?1:0)+(test?1:0);
        if (operations>1) throw new IOException("Select one Secure Relay management operation");
        if (!enabled && operations==0) {
            if (url!=null || certificate!=null || directory!=null) throw new IOException("Specify --secure-relay or a management operation");
            return false;
        }
        if (directory==null) directory=Path.of(System.getenv().getOrDefault("MAVERICK_SECURE_RELAY_STATE",home.resolve("secure-relay").toString()));
        if (url==null) url=System.getenv("MAVERICK_SECURE_RELAY_URL");
        if (certificate==null && System.getenv("MAVERICK_SECURE_RELAY_CERT")!=null)
            certificate=Path.of(System.getenv("MAVERICK_SECURE_RELAY_CERT"));
        AccessStateFiles.createPrivateDirectory(directory);
        if (!exists("identity")) {
            if (status) { System.out.println("No Secure Relay identity"); return true; }
            if (!pair && !register) throw new IOException("Use --secure-relay-pair with a control URL first");
            if (url==null) throw new IOException("Missing --secure-relay-url");
            String der=certificate==null ? "-" : encode(parse(Files.readAllBytes(certificate)).getEncoded());
            var id=RelaySource.Identity.generate();
            new RelaySource(URI.create(url),id,der.equals("-") ? null : parse(decode(der)));
            save("identity",List.of(url,der,id.signing().toJSONString(),id.encryption().toJSONString()));
        }
        var identity=read("identity");
        if (url!=null && !url.equals(identity.get(0))) throw new IOException("Origin mismatch, use a separate state directory");
        url=identity.get(0);
        if (!identity.get(1).equals("-")) leaf=parse(decode(identity.get(1)));
        if (certificate!=null && !parse(Files.readAllBytes(certificate)).equals(leaf)) throw new IOException("Relay certificate mismatch");
        if (exists("channel")) {
            var c=read("channel");
            channel=new RelaySource.Channel(url,new RelaySource.Peer(c.get(0),c.get(1)),c.get(2),
                    new RelaySource.Peer(c.get(3),c.get(4)),RelaySource.Grant.both);
        }
        if (status) {
            System.out.println(url+" (local state) "+(channel!=null ? "paired" : exists("registered") ? "registered, no phone" : "not registered"));
            if(channel!=null) System.out.println("Phone signing key "+channel.recipient().sign());
            return true;
        }
        var keys=new RelaySource.Identity(ECKey.parse(identity.get(2)),ECKey.parse(identity.get(3)));
        source=new RelaySource(URI.create(url),keys,leaf);
        if (unpair) {
            if (channel==null) throw new IOException("No paired phone");
            try { source.revoke(channel); }
            catch(Exception ex) { System.err.println("Relay revocation unconfirmed. Disable channel "+channel.id()+" at the relay."); throw ex; }
            finally { Files.delete(directory.resolve("channel")); }
            return true;
        }
        if (pair || register) {
            if (channel!=null) throw new IOException("Unpair the current phone first");
            if (pair && System.console()==null) throw new IOException("Pair from a private interactive terminal");
            if (!exists("registered")) {
                char[] code;
                if (System.console()==null) {
                    String line=new BufferedReader(new InputStreamReader(System.in)).readLine();
                    code=line==null ? null : line.toCharArray();
                } else {
                    code=System.console().readPassword("One-use source invitation: ");
                }
                if (code==null || code.length==0) throw new IOException("A source invitation is required");
                try { source.register(new String(code)); }
                finally { Arrays.fill(code,'\0'); }
                save("registered",List.of(url));
            }
            if (pair) pair();
            return true;
        }
        if (channel==null) throw new IOException("No phone paired. Run --secure-relay-pair");
        if (test) {
            var request=source.approval(channel,"Maverick SSH MCP pairing test. No SSH connection or command will run. Approve to verify this phone.");
            boolean received=false;
            try {
                System.out.println("Waiting for a response. Keep Secure Relay open.");
                while (true) {
                    Thread.sleep(2000);
                    var answer=source.result(request);
                    if (answer.isPresent()) {
                        received=true;
                        System.out.println(answer.get().approved() ? "Test approved." : "Test declined.");
                        return true;
                    }
                }
            } finally {
                if (!received) {
                    try { source.cancel(request); }
                    catch (Exception ignored) { /* expired or unreachable */ }
                }
            }
        }
        return false;
    }

    InteractionProvider provider() {
        return enabled ? new SecureRelayProvider(source,channel) : null;
    }

    private void pair() throws Exception {
        var console=System.console();
        var offer=source.offer(RelaySource.Grant.both,browserPair);
        Path png=null;
        try {
            if (browserPair) {
                console.printf("Open this private link within two minutes. Do not share it.%n%s/pair#%s%n",url,offer.browserFragment());
            } else {
                var matrix=offer.qr(1);
                int w=matrix.getWidth();
                var image=new BufferedImage(w*6,w*6,BufferedImage.TYPE_BYTE_BINARY);
                for(int y=0;y<w*6;y++) for(int x=0;x<w*6;x++)
                    image.setRGB(x,y,matrix.get(x/6,y/6)?0:0xffffff);
                png=AccessStateFiles.createOwnerOnlyTempFile(directory,"pair-",".png");
                ImageIO.write(image,"png",png.toFile());
                console.printf("Scan privately within two minutes. PNG: %s%n",png);
                console.printf("Terminal QR needs %d columns and %d rows.%n",w+1,(w+1)/2+5);
                for(int y=0;y<w;y+=2) {
                    var row=new StringBuilder();
                    for(int x=0;x<w;x++) row.append(" ▀▄█".charAt((matrix.get(x,y)?1:0)+(y+1<w && matrix.get(x,y+1)?2:0)));
                    console.printf("\033[30;47m%s\033[0m%n",row);
                }
            }
            console.printf("Relay %s%n",url);
            var key=ECKey.parse(read("identity").get(2)).toECPublicKey();
            console.printf("Source signing key %s%n",encode(key.getEncoded()));
            if (leaf!=null) console.printf("TLS SHA-256 %s%n",encode(MessageDigest.getInstance("SHA-256").digest(leaf.getEncoded())));
            if(console.readLine("After allowing pairing on the phone, press Enter. ")==null)
                throw new IOException("Pairing cancelled");
            var c=source.confirm(offer,peer -> "yes".equals(console.readLine(
                    "Phone signing key %s%nCompare with the phone. Allow approvals and input? Type yes: ",peer.sign())));
            try {
                save("channel",List.of(c.owner().sign(),c.owner().box(),c.id(),c.recipient().sign(),c.recipient().box()));
            } catch(IOException ex) {
                source.revoke(c);
                throw ex;
            }
            console.printf("Paired.%n");
        } finally { if (png!=null) Files.deleteIfExists(png); }
    }

    private static X509Certificate parse(byte[] b) throws Exception {
        return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(b));
    }
    private static String encode(byte[] b) {return Base64.getUrlEncoder().withoutPadding().encodeToString(b);}
    private static byte[] decode(String s) {return Base64.getUrlDecoder().decode(s);}
    private boolean exists(String file) {return Files.exists(directory.resolve(file),LinkOption.NOFOLLOW_LINKS);}
    private List<String> read(String file) throws IOException {
        var path=directory.resolve(file);
        if (!Files.isRegularFile(path,LinkOption.NOFOLLOW_LINKS)) throw new IOException("Invalid relay state");
        AccessStateFiles.verifyOwnerOnly(path);
        return Files.readAllLines(path);
    }
    private void save(String file,List<String> lines) throws IOException {
        var tmp=AccessStateFiles.createOwnerOnlyTempFile(directory,"state-",".tmp");
        try {
            Files.write(tmp,lines);
            Files.move(tmp,directory.resolve(file));
        } finally { Files.deleteIfExists(tmp); }
    }
}
