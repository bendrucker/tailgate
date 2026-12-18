<!-- claude-projects-attribution: {"github_login":"bendrucker"} -->
_Requested by **Ben** · [project thread](https://claude.ai/code/project/chan_01MdfZnQTfHKkx33obEiZJti?thread=cmsg_01MdfZnQTfHKkx33obEiZJtiFx2tvSWgCiid5CD9zhA1kK)_

A passkey prompt that fails in the browser never posts the consent form. The log goes silent after the page load. This adds a report from the consent page that tailgate logs with the client, upstream, and user agent.

After a failure the person can approve again from the same page. Page titles lead with tailgate so 1Password names the saved passkey.

## Evidence

```
 "status": "The passkey check did not complete (NotAllowedError). Approve again to retry.",
 "approveDisabled": false,
 "reports": [
  {
   "request": "REQ",
   "name": "NotAllowedError",
...
```

```
ok  	github.com/bendrucker/tailgate/internal/authserver	0.429s
```

Not verified: the 1Password title, since no 1Password runs here.
