# Controlled scenario matrix

The first deterministic corpus is intentionally small and diagnostic. Each row is a hand-authored ground-truth case, not a random sample of production activity.

| Scenario | Identity continuity | Namespace | State delta | Collector evidence | Expected |
|---|---|---|---|---|---|
| same-object-changed-in-gap | Strong, same generation | Same path | Content differs | Lost; close_write covered | blind_changed |
| same-object-unchanged-in-gap | Strong, same generation | Same path | Endpoints match | Lost; close_write covered | baseline_consistent |\n| intermediate-change-and-revert | Strong, same generation | Same path | Endpoints match after transient change/reversion | Lost; close_write covered | baseline_consistent |
| metadata-change-in-gap | Strong, same generation | Same path | Mode differs | Lost; attrib covered | blind_changed |
| same-object-renamed-in-gap | Strong, same generation | Path changed | Endpoints match | Lost; rename covered | baseline_consistent |
| path-replaced-new-generation | Generation differs | Same path | Content differs | Lost; close_write covered | unattributable |
| generation-unavailable | Weak identity | Same path | Content differs | Lost; close_write covered | unattributable |
| divergence-without-known-gap | Strong, same generation | Same path | Content differs | No blind interval or event | unattributable |
| observed-change-with-coverage | Strong, same generation | Same path | Content differs | Direct event; coverage established | observed_modified |

## Known corpus limitations

- Scenarios are currently deterministic and manually specified.
- There is no stochastic workload generator yet.
- There is no measured inode-reuse experiment yet.
- There is no real eBPF/inotify collector adapter yet.
- The harness does not model every filesystem transaction or journal state.
- A change-and-revert case must be added as a separate scenario to demonstrate why endpoint equality cannot prove absence of intermediate activity.
- Metrics on this corpus are development checks only and must not be presented as generalisable accuracy.
