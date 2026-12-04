# Bearer token authentication for HTTPS MCP servers

`inf:integrations:add` accepts an optional `bearerToken` field in its second argument to connect an HTTPS MCP server with a static Bearer token kept in Secrets.
An HTTPS MCP server using Bearer authentication exposes its `bearer` secret slot on `IntegrationsView` for replacement or removal through `inf:integrations:secret`, and keeps `runsRevision` for same-origin address edits.
An older side never sends `bearerToken`, keeps calling `inf:integrations:add` as before, and ignores Bearer rows' extra secret slot or address-edit capability.
