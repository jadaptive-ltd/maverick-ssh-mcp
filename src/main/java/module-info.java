import com.jadaptive.mcp.McpToolsetExtensions;
import com.sshteam.lib.hsm.SshTeamServiceExtension;

module com.jadaptive.mcp {
    requires re2j;
	requires transitive com.sshtools.synergy.common;
	requires com.sshtools.common.logger;
	requires com.sshtools.common.util;
	requires tools.jackson.databind;
	requires info.picocli;
	requires com.sshtools.synergy.client;
	requires com.sshtools.agent;
	requires com.jadaptive.hsm;
	requires com.sshtools.uhttpd;
	requires com.sshtools.jini;
	requires java.net.http;
	requires com.nimbusds.jose.jwt;
	requires com.google.zxing;
	requires java.desktop;
	requires jdk.httpserver;
	requires jetty.servlet.api;
	requires org.eclipse.jetty.server;
	requires transitive com.sshteam.lib;
	requires transitive org.eclipse.jetty.servlet;
	requires io.modelcontextprotocol.sdk.mcp.core;
	requires transitive com.sshteam.lib.hsm;
	exports com.jadaptive.mcp;
    exports com.jadaptive.relay;
	
	uses io.modelcontextprotocol.json.McpJsonMapperSupplier;
	uses McpToolsetExtensions;
	uses SshTeamServiceExtension;
	
	opens com.jadaptive.mcp to info.picocli, tools.jackson.databind;
    uses com.jadaptive.mcp.InteractionProvider;
}
