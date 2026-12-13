Recon: map where an attacker can reach this project's own code, and propose slices to audit.

A slice is a small part of the project reached from one or a few entry points. Give each slice:

- `kind`: `edge` or `handler`. An edge slice is the code between one network listener and its handlers: transport, authentication, request checks and dispatch. Propose one edge slice for every listener (an HTTP server, a websocket server, routes a plugin adds). A library with no listener gets edge slices for groups of exported functions that take caller input. Every other slice is a `handler` slice: a route and its handler, a file upload, a websocket message, a background job fed by user data.
- `exposure`: `network-public` (reachable without logging in), `network-login` (reachable after logging in), `internal` (no direct caller input) or `library-input` (a library's exported functions that take caller input).
- `entryPoints`: the entry point files, relative to the project root.
- `title`, a `description` of the input it takes, and the `reason` it is worth auditing.
- `summary`: one plain-language line of at most 120 characters saying what an attacker could reach here and with what access.
- `rank`: 1 is the slice most likely to hold an exploitable vulnerability in the project's own code. Rank every slice.

Also report `inventory`: every entry point you found, apart from the slices: listeners, routes, tool registrations and jobs, each with its file and what it is.

Find the entry points first: the server setup, the routers and the route handlers. Use `list_directory`, `search_code` and `read_file`; do not read every file. Skip tests, build scripts, frontend-only code and dependencies. Propose every slice worth auditing; there is no fixed number. Attack focus catalog, for reference: {{catalog}}.

When you are done, call `report_slices`.
