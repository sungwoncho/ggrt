---
title: Rules
weight: 3
---

Rules for code and docs in ggrt. They apply to humans and AI agents. How to
write tests is in [Testing](testing.md).

## Design

- Components communicate via messages. No shared state.
- No duplicate structs.
- Prefer explicit over implicit config. A setting has one default and means the
  same on every session. `tunnel-encap-send` is `false` for all peers, not `true`
  on iBGP and `false` on eBGP.
- Make config generic, so that operators have flexibility. A clause or setting works
  everywhere it makes sense, not only in the case we added it for. `set med` works in
  import and export policies, for iBGP and eBGP peers.

## Layout

- A directory is a subsystem, like `bgp` or `bgp/wire`. Start flat, and add
  subdirectories only when a protocol gets as big as BGP. Don't nest deeper.
- Split a big file into siblings with the same prefix, not into a new directory.
  The group comes first, so that related files sort together: `comm.rs`,
  `comm_ext.rs` and `comm_large.rs`, not `ext_comm.rs` and `large_comm.rs`.
- Dependencies go one way: protocols use `krib`, and everything can use `conf`,
  `net` and `telemetry`. Protocols never import each other.

## Naming

- A name says what the value is. A counter of sessions is `session_num`, not
  `session`.
- Give special values a name. Write `if self.had_session()`, not
  `if self.session_num == 0`.
- Use short names for files, modules, functions and variables, and always the
  same short form: `nh` (next hop), `comm` (community), `attr`, `msg`, `stmt`,
  `iface`, `idx`, `dest`, `stats`, `rd` (route distinguisher), `ls`
  (BGP-LS), `mp` (multiprotocol).
- A message between tasks is an `Op` or an `Event`:
  - An `Op` is a request: "do this". `PeerOp::Shutdown` tells a peer task to close
    its session.
  - An `Event` is a fact: "this happened". `RpkiEvent::VrpUpdate` says that the
    VRPs changed.
- Name channel ends after the message: `peer_op_tx`, not `peer_tx`.
- Don't repeat the directory in a file name: `bgp/wire/ls.rs`, not
  `bgp/wire/bgpls.rs`.
- Names of types and enum variants can use `Iface`, `Attr`, `Stmt`, `Stats`, `Addr`,
  `Ls` and `Mp`: `IfaceIndex`, not `InterfaceIndex`. Spell out the rest:
  `NextHopGroup`, not `NhGroup`.
- Spell out what users see: config keywords, ggsh commands, metrics, log keys and
  proto fields.
- No single-letter variable names like `s = server()`.
- Use a newtype for ids, not a bare `u32`, and an enum instead of several fields
  of which only one is set.

## API

For gRPC calls and the internal requests behind them:

- `List` returns many, `Get` returns one: `ListPeers` and `GetPeer`.
- Use the same name in both places. The gRPC call `ListRoutes` sends krib a
  `ListRoutes` request, not `GetRoutes` or `Routes`.

## Code

- Never use `expect` or `unwrap` in production code, even when the value is
  always there today. The daemon must not crash. Return an error with `?`,
  handle the missing case with `let ... else`, or use a default with
  `unwrap_or`. (Tests are fine.)
- Put imports at the top of the file, not inline, and don't use fully
  qualified paths instead of imports. Imports used only by tests go at the
  top of the test module.
- Don't be afraid of a large change if it is the right one. Don't pick a design
  because its diff is smaller. When a function needs a new argument, add it and
  change all callers. Don't add a wrapper to avoid touching them.

## Comments

- Keep comments short and to the point. No divider comments
  (`// -------`), no long explanations.
- Say what a thing is, don't overexplain or justify it. Leave out where it
  comes from, which fn sets it, when to call it, and what the code already
  shows. Write `/// Resolved import policies.`
- Don't overfit a comment to the change you are making. Describe the thing
  itself, not the one case you added it for. Write
  `// s4: router_id=1.1.1.1, peers only with s3`, not
  `// s4: router_id=1.1.1.1 like s1, peers only with s3, for the peer_addr case`.
- Don't refer to ggrt in the third person (`ggrt sends ...`). Write
  `we send ...`.

## RFCs

In comments and docs:

- Cite the RFC with its number each time: `RFC 4724 Section 4.1`, not
  `Section 4.1`.
- Don't quote paragraphs, and don't explain why the RFC has a rule.
- Check the RFC text before you cite it.

## Docs

- Write what a human would write: short, plain, and without every detail. Use
  tables and bullets, no walls of text.
- Readers care about behavior, not code: don't name source files, functions or
  types, and don't describe how the code works or what a file contains.
  Pointing at examples and test helpers is fine. Specs may also name types.
- Explain the problem first, then what we do about it. A reader who doesn't know
  the problem can't follow the solution.
- Use a concrete example with real names and addresses. Write "wg0 goes to Alice
  and wg1 to Bob, and both have 172.20.0.1", not "several interfaces can have the
  session's address". Put the values in a table if there are more than a few.
- If a sentence is unclear, explain it better. Don't just shorten or delete it.
- Design pages are for contributors. Don't link to them to explain something in
  user docs: explain it on the page itself.
- Be exact about edge cases. Write "if the kernel still has at least one of our
  routes", not "if the kernel still has our routes".
- Say what happens, not only what doesn't. "We don't wait" leaves the reader
  asking what we do instead.
- Document a design decision when we differ from what most implementations do:
  what we chose and why, in a sentence or two. Don't name the others. Also
  document it when we go beyond what an RFC requires: we filter tunnel
  information on iBGP too, and RFC 9012 Section 11 requires that by default only
  on eBGP.
- Don't split a feature into many small pages.
- Draw diagrams in Mermaid, not ASCII, with at most about 10 boxes.
- Use plain ASCII in docs and comments: write `Section`, not `§`, and `->`, not
  unicode arrows.
