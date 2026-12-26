# ggrt docs

Published at https://ggrt.roggnet.com/docs/ from each release. The site
itself is in [roggnet/website-ggrt](https://github.com/roggnet/website-ggrt).

- [ggrt](ggrt/_index.md): [getting started](ggrt/getting-started.md),
  [architecture](ggrt/architecture.md),
  [configuration](ggrt/configuration.md), [ggsh](ggrt/ggsh.md),
  [metrics](ggrt/metrics.md), [Rust library](ggrt/library.md).
- [BGP](bgp/_index.md): [architecture](bgp/architecture.md),
  [configuration](bgp/configuration.md), [policy](bgp/policy.md),
  [tunnel encapsulation](bgp/tunnel-encapsulation.md),
  [supported RFCs](bgp/rfcs.md).
- [krib](krib/_index.md): [design](krib/design.md),
  [configuration](krib/configuration.md),
  [future work](krib/future-work.md).
- [Contributing](contributing/_index.md):
  [development setup](contributing/setup.md), [testing](contributing/testing.md),
  [rules](contributing/rules.md).

Each directory is a sidebar section, and its `_index.md` is only an
index: one line and links to the pages. Each page starts with front matter: `title` and `weight`
(sidebar order). Link to other pages with relative `.md` paths, so links
work on GitHub and on the site.
