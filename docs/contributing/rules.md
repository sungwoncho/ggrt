---
title: Rules
weight: 3
---

Rules for code and docs in ggrt. They apply to humans and AI agents. How to
write tests is in [Testing](testing.md).

## Design

- Components communicate via messages. No shared state.
- No duplicate structs.

## Naming

- A name says what the value is. A counter of sessions is `session_num`, not
  `session`.
- Give special values a name. Write `if self.had_session()`, not
  `if self.session_num == 0`.
- Spell out type names: `NextHopGroup`, not `NhGroup`. Variables and functions
  can use `nh`, `iface` and `idx`.
- No single-letter variable names like `s = server()`.
- Use a newtype for ids, not a bare `u32`, and an enum instead of several fields
  of which only one is set.

## API

For gRPC calls and the internal requests behind them:

- `List` returns many, `Get` returns one: `ListPeers` and `GetPeer`.
- Use the same name in both places. The gRPC call `ListRoutes` sends krib a
  `ListRoutes` request, not `GetRoutes` or `Routes`.

## Code

- Never use `expect` or `unwrap` in production code. The daemon must not
  crash. (Tests are fine.)
- Put imports at the top of the file, not inline, and don't use fully
  qualified paths instead of imports. Imports used only by tests go at the
  top of the test module.

## Comments

- Keep comments short and to the point. No divider comments
  (`// -------`), no long explanations.
- Say what a thing is, don't overexplain or justify it. Leave out where it
  comes from, which fn sets it, when to call it, and what the code already
  shows. Write `/// Resolved import policies.`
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
- Be exact about edge cases. Write "if the kernel still has at least one of our
  routes", not "if the kernel still has our routes".
- Say what happens, not only what doesn't. "We don't wait" leaves the reader
  asking what we do instead.
- Document a design decision when we differ from what most implementations do:
  what we chose and why, in a sentence or two. Don't name the others.
- Don't split a feature into many small pages.
- Draw diagrams in Mermaid, not ASCII, with at most about 10 boxes.
- Use plain ASCII in docs and comments: write `Section`, not `§`, and `->`, not
  unicode arrows.
