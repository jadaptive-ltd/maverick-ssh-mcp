// Synthetic paired test client for Secure Relay integration/paired.cjs only.
// Run in a disposable process on loopback. Never pair with a real account.
package com.jadaptive.mcp;
import com.jadaptive.relay.RelaySource;
import com.sshteam.lib.hsm.*;
import io.modelcontextprotocol.client.*;
import io.modelcontextprotocol.client.transport.HttpClientStreamableHttpTransport;
import io.modelcontextprotocol.spec.McpSchema;
import java.util.*;
import java.nio.file.*;
import java.io.*;
import java.time.Duration;

public class FormLoopback {
    public static void main(String[] args) throws Exception {
        exercise(args);
        System.exit(0);
    }
    static void exercise(String[] args) throws Exception {
        var input = new BufferedReader(new InputStreamReader(System.in));
        var source=new RelaySource(java.net.URI.create(args[0]),RelaySource.Identity.generate());
        source.register(input.readLine());
        var offer=source.offer(RelaySource.Grant.both);
        System.out.println(offer.payload());
        var sign=input.readLine();
        var channel=source.confirm(offer,peer->peer.sign().equals(sign));
        var relay=new SecureRelayProvider(source,channel);
        var directory=Path.of(args[1]);
        try(var runtime=new McpRuntime(new SshTeamsService(SshTeamsDeviceStore.forPath(directory)),
                new DumbToolGate(),McpRuntime.Mode.HTTP,"127.0.0.1",0,"/mcp",null,false,null,null,directory,false)){
            runtime.enableLocalAuthentication(Duration.ofMinutes(5),relay);
            runtime.start();
            try(var user=McpClient.sync(HttpClientStreamableHttpTransport.builder("http://127.0.0.1:"+runtime.httpPort())
                .endpoint("/mcp").build()).build()){
                user.initialize();
                var schema=new tools.jackson.databind.ObjectMapper().readValue(Files.readString(Path.of("examples/certificate.json")),Map.class);
                var first=user.callTool(new McpSchema.CallToolRequest("secure_relay_form",Map.of("title","Certificate details","wizard",schema)));
                var op=((Map<?,?>)first.structuredContent()).get("operationId");
                System.out.println("request");
                for(int i=0;i<70;i++){
                    Thread.sleep(400);
                    var reply=user.callTool(new McpSchema.CallToolRequest("ssh_operation_status",Map.of("operationId",op)));
                    var end=(Map<?,?>)reply.structuredContent();
                    if("completed".equals(end.get("status"))){
                        if(!Map.of("action","finish","values",Map.of("cn","example.org","san","www.example.org")).equals(end.get("result"))) throw new AssertionError();
                        System.out.println("confirmed");
                        return;
                    }
                }
                throw new AssertionError();
            }
        }
    }
}
