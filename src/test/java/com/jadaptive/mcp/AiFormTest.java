package com.jadaptive.mcp;

import java.nio.file.*;
import java.util.*;
import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import static org.junit.jupiter.api.Assertions.*;
import tools.jackson.databind.ObjectMapper;
import com.sshteam.lib.hsm.SshTeamsDeviceStore;
import com.sshteam.lib.hsm.SshTeamsService;
import io.modelcontextprotocol.client.*;
import io.modelcontextprotocol.client.transport.HttpClientStreamableHttpTransport;
import io.modelcontextprotocol.spec.McpSchema;

class AiFormTest {
    @TempDir Path directory;
    static class Relay implements InteractionProvider {
        Requests requests;
        public boolean supportsForms(String id){return true;}
        public String name(){return "test";}
        public AutoCloseable start(Requests requests){this.requests=requests;return ()->{};}
        public Optional<String> userUrl(String id){return Optional.of("https://relay.example.org/s/fixture");}
    }
    private static Map<String,Object> example() throws Exception {
        return Map.of("title","Certificate details","wizard",new ObjectMapper().readValue(
                Files.readString(Path.of("src/test/resources/relay-certificate.json")), Map.class));
    }
    private static McpSyncClient client(int port) {
        var c=McpClient.sync(HttpClientStreamableHttpTransport.builder("http://127.0.0.1:"+port)
                .endpoint("/mcp").build()).build();
        c.initialize();
        return c;
    }
    private static Map<?,?> call(McpSyncClient client,String tool,Map<String,Object> args){
        var result=client.callTool(new McpSchema.CallToolRequest(tool,args));
        assertFalse(Boolean.TRUE.equals(result.isError()),result::toString);
        return (Map<?,?>)result.structuredContent();
    }
    @Test void httpForm() throws Exception {
        var relay=new Relay();
        try(var runtime=new McpRuntime(new SshTeamsService(SshTeamsDeviceStore.forPath(directory)),
                new DumbToolGate(),McpRuntime.Mode.HTTP,"127.0.0.1",0,"/mcp",null,false,null,null,directory,false)){
            runtime.enableLocalAuthentication(Duration.ofMinutes(5),relay);
            runtime.start();
            try(var user=client(runtime.httpPort());var other=client(runtime.httpPort())){
                var initial=call(user,"secure_relay_form",example());
                assertEquals("awaiting_input",initial.get("status"));
                assertEquals("https://relay.example.org/s/fixture",initial.get("interactionUrl"));
                assertEquals("ssh_operation_status",initial.get("pollTool"));
                Map<String,Object> op=Map.of("operationId",initial.get("operationId"));
                var challenge=relay.requests.pending().getFirst();
                assertEquals(example().get("wizard"),challenge.wizard());
                assertTrue(other.callTool(new McpSchema.CallToolRequest("ssh_operation_status",op)).isError());
                assertTrue(other.callTool(new McpSchema.CallToolRequest("ssh_operation_cancel",op)).isError());
                var values=Map.of("field-0","""
                        {"action":"finish","values":{"cn":"example.org","san":"www.example.org"}}
                        """);
                assertTrue(relay.requests.respond(challenge.requestId(),challenge.challengeId(),values,InteractionProvider.Retention.ONCE));
                assertFalse(relay.requests.respond(challenge.requestId(),challenge.challengeId(),values,InteractionProvider.Retention.ONCE));
                Map<?,?> end=call(user,"ssh_operation_status",op);
                for(int i=0;i<50 && "processing".equals(end.get("status"));i++){
                    Thread.sleep(20);
                    end=call(user,"ssh_operation_status",op);
                }
                assertEquals("completed",end.get("status"));
                assertEquals(Map.of("action","finish","values",Map.of("cn","example.org","san","www.example.org")),end.get("result"));
                var second=call(user,"secure_relay_form",example());
                var cancel=call(user,"ssh_operation_cancel",Map.of("operationId",second.get("operationId")));
                assertEquals("cancelled",cancel.get("status"));
                assertFalse(cancel.containsKey("result"));
            }
        }
    }
    @Test void dataOnly() throws Exception {
        var form=new AiForm(example());
        assertEquals(Map.of("cn","example.org"),form.result("""
            {"action":"finish","values":{"cn":"example.org"}}
            """).get("values"));
        for(String invalid:List.of("{}","{\"action\":\"allow_global\",\"values\":{}}",
                "{\"action\":\"finish\",\"values\":{\"cn\":\"bad host\"}}",
                "{\"action\":\"finish\",\"values\":{\"cn\":\"example.org\",\"extra\":\"true\"}}",
                "{\"action\":\"finish\",\"values\":{\"cn\":\"example.org\",\"unknown\":\"x\"}}"))
            assertThrows(IllegalArgumentException.class,()->form.result(invalid));
        assertThrows(IllegalArgumentException.class,()->new AiForm(Map.of("title","Test","wizard",
                Map.of("schema","secure-relay/form/1","preset","command-review"))));
        var args=example();
        var page=(Map<?,?>)((List<?>)((Map<?,?>)args.get("wizard")).get("pages")).getFirst();
        ((Map)((List<?>)page.get("fields")).getFirst()).put("type","password");
        assertThrows(IllegalArgumentException.class,()->new AiForm(args));
    }
}
