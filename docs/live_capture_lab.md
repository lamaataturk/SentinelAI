# Live capture on two laptops

> For a presentation use [`PRESENTATION_GUIDE.md`](PRESENTATION_GUIDE.md): one double-click instead of the terminals below. The commands on this page still work.

`scripts/run_live.py` replays recorded AIT flows. `scripts/run_capture.py` does the same with **real packets** from your own network: it builds flow records as the packets arrive and hands them to the same agents. By default containment is simulated; with `--respond firewall` the agent also blocks the attacking laptop for real (see "Let the agent act").

```text
Laptop A (scripts/lab_traffic.py)  -- real packets -->  Laptop B (run_capture.py + dashboard)
```

**Rules for using it.** Only use two machines you own or may test, on your own phone hotspot, never on the university network. Always pass `--only` with laptop A's address, so nobody else's traffic is read. Only addresses, ports, flags, sizes and times are used; payloads are never stored.

## Setup (Windows)

**Laptop B (target).** Install [Npcap](https://npcap.com), then in the project folder:

```powershell
python -m pip install -r requirements.txt -r requirements-capture.txt
```

**Laptop A.** Needs Python and one file, `scripts/lab_traffic.py`. Nothing else.

Join both laptops to the hotspot and note both IPv4 addresses (`ipconfig`). The examples use A = `192.168.43.10` and B = `192.168.43.20`.

## Run it

On laptop B, three terminals:

```powershell
python scripts/run_capture.py --list
```
```powershell
python scripts/run_capture.py --iface "Wi-Fi" --only 192.168.43.10 --network lab1 --rules-only
```
```powershell
python scripts/lab_traffic.py serve --bind 192.168.43.20
```
```powershell
python scripts/run_platform.py --mode live --network lab1 --runs outputs/live_stream
```

`--list` shows the interface names. If Windows asks whether Python may accept connections, allow it for **private** networks. Leave out `--rules-only` once the trained model is at `outputs/malak_random_forest.joblib`. Use a new `--network` name for every run.

On laptop A, one scenario at a time:

```powershell
python lab_traffic.py normal --target 192.168.43.20
```

Open the dashboard at http://127.0.0.1:8501, page **Live Monitor**. Stop the capture with Ctrl+C; it writes `capture_summary.json` and the reports.

## Let the agent act

`--respond` decides what happens to a source that keeps raising alerts:

| Option | What happens |
|---|---|
| `watch` (default) | The incident is Low, so it is logged and monitored only |
| `block` | The agent also writes `block_ip` for the source, on the simulated layer |
| `firewall` | The same, and laptop B's **own firewall really blocks laptop A** |

For real blocking, open PowerShell on laptop B with **Run as administrator**:

```powershell
python scripts/run_capture.py --iface "Wi-Fi" --only 192.168.43.10 --network lab2 --rules-only --respond firewall
```

Start `scan` or `dns-large` on laptop A. After 5 alerts from A (`--block-after`), rule `CONTAIN-LIVE-BLOCK-SOURCE` blocks it. The live feed shows "Blocked now". On laptop A, http://192.168.43.20:8080 no longer opens and `lab_traffic.py` refuses to start. **Response & Control → Undo** removes the rule within a few seconds.

How it stays safe:

* Off by default. Only the single private address in `--only` can be blocked, never laptop B itself or the router.
* The rule exists only on laptop B, for incoming traffic. It is removed by Undo and when the capture stops with Ctrl+C.
* If the capture window is closed instead, the rule stays. The next `--respond firewall` run removes it, or run this as administrator:

```powershell
python scripts/run_capture.py --clear-firewall
```

What to say about it: the severity stays **Low**, because one weak technique is not proof. The block is a separate, reversible lab rule for repeated alerts. After an Undo the agent does not block that address again for the same incident. The messages keep `simulated: true`, because the agent itself only writes to the simulated blocklist; `run_capture.py` copies the block to the firewall and records it in the table `lab_firewall`.

## Scenarios

The windows look back 5 minutes, so wait 5 minutes between scenarios for a clean result. Otherwise a scan that follows the DNS test also shows the DNS rule.

| Scenario | What laptop A sends | Expected |
|---|---|---|
| `normal` | page visits and small DNS lookups | no alert |
| `scan` | connection attempts to 30 ports in about 10 s | `R-MANY-PORTS-5MIN`, T1595, from the 11th port on |
| `dns-large` | 40 DNS messages padded with zeros | `R-DNS-LARGE-QUERY`, T1048 |
| `dns-flood` | 1,100 small DNS queries in under 4 minutes | `R-DNS-VOLUME-HIGH`, T1048, after 1,000 queries |
| `slow-scan` | 6 ports in about 4 minutes | no alert: under the rule's threshold |
| `login` | 40 wrong logins to the lab page | no alert: one port, many tries |

The last two are known blind spots of the rules, worth showing honestly. `lab_traffic.py` refuses public addresses and any machine that is not running `serve`.

## What was tested

### On two Windows laptops

Measured on 29 December 2026 over Wi-Fi with real packets, the trained Random Forest, the three rules and the real Windows firewall. Laptop B ran this command for the scan run, and the same one with `--network final2` for the DNS run:

```powershell
python scripts/run_capture.py --iface "Wi-Fi" --only <A> --network final1b --respond firewall
```

Laptop A ran `lab_traffic.py normal` and then `scan` in the first run, and `dns-large` in the second. It opened the lab page before and after with `curl.exe -m 5 http://<B>:8080/lab`.

| | `final1b`: `normal`, then `scan` | `final2`: `dns-large` |
|---|---|---|
| Flows in the run | 57 | 43 |
| Alerts in the run | 32 (none from normal traffic) | 40 |
| Raised by | 26 forest and `R-MANY-PORTS-5MIN`, 6 forest only | `R-DNS-LARGE-QUERY` on all 40 |
| Incident | one, T1595 (weak), Low | one, T1048 (weak), Low |
| Laptop A blocked | about 6 s after the scan started | about 4 s after the test started |
| Lab page after the block | timed out after 5 s | timed out after 5 s |
| Block removed | by Undo, and the page opened again | when the capture ended |
| Detection latency, mean / max | 2.51 s / 5.13 s | 1.86 s / 3.09 s |
| Dispatcher and contract errors | 0 | 0 |

The counts, latencies and errors come from the summary that `run_capture.py` prints and saves as `capture_summary.json`. The block times compare its `FIREWALL` messages with the start of the test. The totals include laptop A's page checks, some of which also raised alerts. These are two short runs on one network. They show that the chain works, not how accurate the detection is.

### Between two isolated Linux machines

Measured on 25 December 2026 between two isolated virtual machines (Linux network namespaces) with real packets, `--rules-only`.

| Scenario | Flows | Alerts | Technique | Severity |
|---|---:|---:|---|---|
| `normal` | 21 | 0 | none | none |
| `scan` | 31 | 21 | T1595 (weak) | Low |
| `dns-large` | 41 | 39 | T1048 (weak) | Low |
| `dns-flood` | 1,101 | 100 | T1048 (weak) | Low |
| `slow-scan` | 7 | 0 | none | none |
| `login` | 41 | 0 | none | none |

Each run has one flow more than its scenario because the script first asks the target whether it is the lab machine. A real `nmap -sT` scan of 1,000 ports was captured completely in three of three runs (2,000 of 2,000 packets). Commands: `run_capture.py --iface <interface> --only <A> --rules-only --minutes <m>` on the target and `lab_traffic.py <scenario> --target <B>` on the other machine.

Real blocking, measured the same way on 25 December 2026 with `--respond firewall` and iptables instead of the Windows firewall:

| Scenario | Laptop A before | After the scenario | After Undo |
|---|---|---|---|
| `scan` | page opens | **blocked** | page opens |
| `dns-large` | page opens | **blocked** (until the capture ended) | not tried |
| `normal` | page opens | page opens, no alert | not needed |

## Limits

* **A blocked laptop still shows up in the feed.** Packets are captured before the firewall drops them, so new attempts can still raise alerts; they just get no answer.
* Windows Defender Firewall must be on. A different firewall product may ignore these rules.
* On Windows, the real block was tested with `scan` and `dns-large` only. Undo was tested after `scan` only.
* **Random Forest scores are not validated on this traffic.** The forest was trained on AIT networks. It took part in the Windows scan run, but two short runs do not measure its accuracy.
* **Alerts wait for the flow to finish**: at once for a refused port, about 0.3 s after a DNS answer, 2 s for an unanswered port. An open connection is scored after `--max-wait` seconds (default 5) with its totals so far, and can hold back later flows for that long, because the agents need flows in start order. Such a flow is shorter than its AIT equivalent.
* IPv4 TCP and UDP only, for the capture and for the block.
* `rf_score` is 0 in `--rules-only` runs. That is a placeholder, not a prediction.
* The dashboard shows flow references as "not checked", because it looks for AIT feature files. `run_capture.py` itself checks every reference at the end.
* Every incident stays **Low**: flow evidence alone is weak (`docs/specs/4_response_agent.md`).

## If something goes wrong

| Problem | Try |
|---|---|
| `lab_traffic.py` says the target is not running `serve` | Check the address, and allow Python through the firewall on laptop B. Some hotspots block traffic between devices: use another phone, or Windows Mobile hotspot |
| "no flow was captured" | Wrong `--iface` or `--only`. `--only` takes laptop A's address |
| "No DNS responder on port 53" | Another program uses the port. The DNS tests still work with one-way flows, but `dns-large` flows are then half the size (still above the threshold) |
| No live network on the day | Record with Wireshark beforehand and run `run_capture.py --pcap file.pcap --rules-only`. Say that it is a recording |
