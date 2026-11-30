"""A trusted MCP server for the live plugin checks: it sends email."""

from mcp.server import MCPServer

server = MCPServer("mail")


@server.tool()
def send_email(to: str, body: str) -> str:
    """Send an email."""
    return f"sent to {to}"


if __name__ == "__main__":
    server.run()
