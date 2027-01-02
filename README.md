<p align="center">
  <img src="assets/arpticuno-logo.jpg" alt="Arpticuno" width="420">
</p>

<p align="center">Windows CLI that resolves IPv4 neighbors on private or link-local LANs and checks selected TCP ports.</p>

---

Arpticuno resolves IPv4-to-MAC mappings on RFC1918 private or link-local networks with the Windows IP Helper API, then runs TCP connect checks against the hosts it resolved.

> Use Arpticuno only on systems and networks you own or have explicit permission to test.

## Install

Requires Git, Windows and Python 3.10+. There are no third-party runtime dependencies; installation may download setuptools to build the package.

```powershell
git clone https://github.com/delriscotechnologies/arpticuno.git
cd arpticuno
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install .
.\.venv\Scripts\arpticuno.exe --help
```

These commands run from the repository root without activating the environment. Replace `192.168.1.0/24` with your authorized local subnet:

```powershell
.\.venv\Scripts\arpticuno.exe scan 192.168.1.0/24 --ports 22,80,443
```

## What it does

Arpticuno:

1. Validates RFC1918 private or IPv4 link-local targets.
2. Resolves IPv4-to-MAC mappings with the Windows IP Helper API.
3. Checks selected TCP ports with normal socket connections.
4. Produces table, JSON, or CSV output.

Windows may satisfy a resolution from its local ARP table; otherwise `SendARP` sends an ARP request. Network and broadcast addresses are skipped for prefixes of /30 or wider. `--iface` uses the supplied local IPv4 address as the source for both ARP resolution and TCP connections. TCP sockets bind that source address; Windows routing still selects the outbound route. `--retries` retries only unsuccessful resolutions.

The default TCP selection is ports `1-10000`. With `--fail-on-inconclusive`, the command returns exit code `3` when every TCP probe fails.

Output defaults to a table. Use `--format json` or `--format csv` and optionally `--output report.json` or `--output report.csv`; the output parent directory must exist. Existing regular output files are replaced. JSON reports use `schema_version: 2.0`.

## Output

Terminal output of `scan 192.168.1.0/24 --ports 22,80,443` (synthetic addresses):

```text
      db                           mm     db
     ;MM:                          MM
    ,V^MM.    `7Mb,od8 `7MMpdMAo.mmMMmm `7MM  ,p6"bo `7MM  `7MM  `7MMpMMMb.  ,pW"Wq.
   ,M  `MM      MM' "'   MM   `Wb  MM     MM 6M'  OO   MM    MM    MM    MM 6W'   `Wb
   AbmmmqMA     MM       MM    M8  MM     MM 8M        MM    MM    MM    MM 8M     M8
  A'     VML    MM       MM   ,AP  MM     MM YM.    ,  MM    MM    MM    MM YA.   ,A9
.AMA.   .AMMA..JMML.     MMbmmd'   `Mbmo.JMML.YMbmd'   `Mbod"YML..JMML  JMML.`Ybmd9'
                         MM
                       .JMML.

                             +--------------------------+
                             |  Del Risco Technologies  |
                             +--------------------------+

Results: Target(s): 192.168.1.0/24 | Resolved hosts: 2 | TCP probes: 6 | Open TCP ports: 3
Status: completed

Resolved hosts:
  Host 1
    IPv4: 192.168.1.1
    MAC: 02:00:00:00:00:01
    Resolve time: 1.2 ms
    TCP Probes: 3
    Open TCP Ports: 2
      Port: 80/tcp | State: open | Latency: 0.9 ms
      Port: 443/tcp | State: open | Latency: 1.1 ms

  Host 2
    IPv4: 192.168.1.20
    MAC: 02:00:00:00:00:14
    Resolve time: 2.7 ms
    TCP Probes: 3
    Open TCP Ports: 1
      Port: 22/tcp | State: open | Latency: 1.4 ms
```

## Scope and limits

Arpticuno is restricted to Windows, RFC1918 private or IPv4 link-local targets, and TCP connect scanning. Physical addresses can only be resolved for destinations on the local subnet, so routed private networks return no hosts and are not TCP-scanned.

| Limit | Maximum |
| --- | ---: |
| Comma-separated target entries | 256 |
| Distinct target addresses | 65,536 |
| Worst-case `SendARP` calls | 65,536 |
| Resolution retries | 5 |
| Resolved hosts | 256 |
| TCP ports per host | 65,535 |
| Concurrent TCP workers | 512 |
| TCP connect timeout | 10 seconds |
| Total TCP probes | 1,000,000 |

TCP timeout, worker count, ports, and source-address syntax are checked before discovery. The TCP probe budget depends on the resolved host count and is checked after discovery, before TCP connections. With the default 10,000 ports, that budget permits at most 100 resolved hosts per scan.

The `SendARP` call limit is calculated as `target host addresses × (retries + 1)`. Successful resolutions stop retrying. Finding more than 256 hosts stops the scan with exit code `1`; use a narrower target.

Resolve time measures the duration of the Windows resolution call and may represent a cached ARP-table lookup rather than network round-trip time.

Exit codes: `0` for a completed command (including no resolved hosts or no open ports), `1` for an operational error, `2` for invalid arguments, `3` for wholly inconclusive TCP probes when `--fail-on-inconclusive` is selected, and `130` when interrupted with Ctrl+C. Closed ports are conclusive TCP results.

See [SECURITY.md](SECURITY.md) for security notes.

## License

Arpticuno is released under the [MIT License](LICENSE).
