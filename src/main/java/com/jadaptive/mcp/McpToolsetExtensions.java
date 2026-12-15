package com.jadaptive.mcp;

import com.sshteam.lib.hsm.SshTeamsService;

import io.modelcontextprotocol.server.McpServer.SyncSpecification;
 
public interface McpToolsetExtensions {

	void register(SyncSpecification<?> spec, HandleRegistry registry, ToolGate toolGate,
			SshTeamsService sshTeamService);
}
