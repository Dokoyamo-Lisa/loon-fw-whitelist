# Firewall Auto-Whitelist for Loon

A Loon plugin that keeps your device's exit IP on a firewall whitelist: po0's, or your own server's. A clean rebuild of the Loon part of [po0fw](https://github.com/reallinzc/po0fw).

| File | What it is |
|---|---|
| `fw-whitelist-po0.plugin` | The plugin, preset for po0's API. Ready to install |
| `fw-whitelist.plugin` | The same plugin for your own server |
| `fw-whitelist.js` | The script both plugins run. Loon downloads it from this repo |

## Install for po0

In Loon, go to **Configuration → Plugins → +** and paste this URL:

```
https://raw.githubusercontent.com/Dokoyamo-Lisa/loon-fw-whitelist/main/fw-whitelist-po0.plugin
```

Or open this link in Safari on your iPhone, which hands the plugin to Loon (GitHub won't make `loon://` links clickable):

```
loon://import?plugin=https%3A%2F%2Fraw.githubusercontent.com%2FDokoyamo-Lisa%2Floon-fw-whitelist%2Fmain%2Ffw-whitelist-po0.plugin
```

Then:

1. Open the plugin's settings and paste your `pgnfw_` token(s) into **po0 tokens**. For several machines, separate them with `|` or commas. To pin one to a slot so it's never evicted, add `@N` after it, e.g. `pgnfw_xxx@0`.
2. Run **po0-fw-manual** from Loon's script list. You'll get a notification like:

   ```
   [manual] 1/1 listed · exit 1.2.3.0/24
   #1 OK — listed 2/5
       1.2.3.0/24  <- you
       5.6.7.0/24
   ```

3. Compare it with the whitelist in po0's console.

For an existing installation, refresh the plugin and check that **API base URL** is `https://43.142.1.200`. If Loon kept a saved value for the old address, update that field. Keep your existing **po0 tokens** values.

The po0 preset uses `https://124.221.69.228` as its **Backup API base URL**. If the primary still has a network error after three attempts or returns HTTP 5xx, the plugin switches to the backup for that token. Both endpoints use the same token, slot, DIRECT routing, 10-second request timeout, and two network-error retries after 3 and 6 seconds. Both responses are checked against the same whitelist rules. The script marks backup results with `backup:` in the log and in any notification. Each run starts with the primary API.

What this README says about how po0 behaves server-side comes from po0fw's comments, not from po0's documentation.

## Install for your own server

Your server needs to implement the contract below. Then either:

- Install `https://raw.githubusercontent.com/Dokoyamo-Lisa/loon-fw-whitelist/main/fw-whitelist.plugin`, set **API base URL** in its settings, and also add a rule of your own to send your API host DIRECT. A plugin installed from a URL can't be edited, and its built-in rule only covers `fw.example.com`.
- Or fork this repo, replace `fw.example.com` in `fw-whitelist.plugin` with your host, and install your fork's raw URL.

## How the client works

1. **Triggers.** Loon has no "proxy switched on" trigger, so the script uses three:
   - **network-changed** (`-event` tag): Wi-Fi/cellular switches. Waits 3s for the new network, then sends the request.
   - **cron every minute** (`-cron` tag, `"* * * * *"`). Each tick sends one request, which re-adds you if you were evicted. If ticks stopped for more than about 3 minutes, Loon or the proxy was off, and the first tick after it comes back counts as a **reconnect**: it starts a new notification round.
   - **generic** (`-manual` tag): you tap it. It sends at once, with no wait.
   - The script tells these apart by tag, which Loon gives it as `$script.name`.
   - The plugin files deliberately stay plain: a 5-field cron, no comment lines inside sections, no `#!icon`, and no commas inside `desc=` text. An earlier version with a 6-field 15-second cron and those extras was reported never to start its automatic scripts.
   - Before Loon 3.5.1 (983), Loon ran only the **first** `network-changed` script in your config. In 983 and later, every enabled one runs.
   - **Units:** the script works in milliseconds everywhere, including Loon's `$httpClient` `timeout` option. Passing `10` there means 10 ms, which caused the earlier `NSURLErrorDomain Code=-1001` timeouts. The plugin's script time limit is in seconds (90 for po0, 60 for the custom preset).
2. **Request per token:** `POST <api>/api/firewall/<token>/add` with an empty body. The server reads your IP from the connection itself.
3. **DIRECT rule.** Without it, Loon might send the request through your proxy, and the server would whitelist the proxy's exit IP.
4. **Check the reply.** You count as whitelisted if `currentIp` matches a `whitelist` entry, exactly or within the same /24.
5. **Notifications** (the **Notify** setting):
   - `once` (default): the first success on each network, then quiet. It notifies again after a network change, a reconnect, or a change in your exit IP (even without a network event). While failing, it notifies when the result changes, and once more when it recovers.
   - `changes`: when a token's exit IP or OK/FAIL result changes.
   - `always`: after every run that sent a request, about once a minute.
   - Whatever the setting, these always notify: manual runs, and any run where a token still gets a network error after all 3 attempts (`FAILED after retries`).
   - The subtitle starts with why the run happened: `[network]`, `[reconnect]`, `[refresh]` or `[manual]`. Every run that sends a request is also logged to Loon's script log.

## Server contract (what you need to implement)

### `POST /api/firewall/{token}/add[?slot=N]`

- **Auth:** the token in the path. Return 401/404 for an unknown token.
- **Client IP:** the TCP source address. Behind a reverse proxy, use `X-Forwarded-For` / `X-Real-IP`, but only when the request comes from your own proxy.
- **Normalize** the IP to its /24 (`1.2.3.77` → `1.2.3.0/24`). For IPv6, a /64 is the usual equivalent.

**Write rules, no slot:**
- Already listed → only refresh `updated_at`. This repeat call must not use up a new entry.
- Not listed, list not full → insert with `slot = null`.
- Not listed, list full → delete the unpinned entry with the oldest `updated_at`, then insert. If every entry is pinned, reject (e.g. 409).

**Write rules, `?slot=N`:**
- Your IP already in slot N → refresh `updated_at`.
- Slot N holds another IP → replace it.
- Your IP is listed without a slot → move it to slot N.
- Your IP already holds a different slot → **403**.

**Response, 200:**

```json
{
  "enabled": true,
  "limit": 5,
  "currentIp": "1.2.3.0/24",
  "whitelist": [
    { "ip": "1.2.3.0/24", "slot": null },
    { "ip": "5.6.7.0/24", "slot": 0 }
  ]
}
```

**Applying the list:** after each change, sync the list to the real firewall. For example, with an nftables set and the rule `ip saddr @fw_allow tcp dport <port> accept`, add and remove `/24` elements as the list changes.

## Security notes

- The token is the only credential. Make tokens long and random, use HTTPS only, and rate-limit the endpoint.
- A /24 on a cellular network also covers other customers of that carrier. If you need it tighter, whitelist exact IPs; the script already handles both.
- Nothing can remove an entry except eviction. Give yourself a way to delete entries on the server side as well.
