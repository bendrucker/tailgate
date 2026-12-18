<!-- claude-projects-attribution: {"github_login":"bendrucker"} -->
_Requested by **Ben** · [project thread](https://claude.ai/code/project/chan_01MdfZnQTfHKkx33obEiZJti?thread=cmsg_01MdfZnQTfHKkx33obEiZJtiFx2tvSWgCiid5CD9zhA1kK)_

The `lint` check fails on main since #71, which blocks tagging v0.1.4. This swaps the test's discarding text handler for `slog.DiscardHandler`, which sloglint asks for.

## Evidence

```
0 issues.
```

```
ok  	github.com/bendrucker/tailgate/internal/proxy/httptransport	1.283s
```
