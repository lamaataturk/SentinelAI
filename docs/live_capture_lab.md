# Live capture on two laptops

`scripts/run_live.py` replays recorded AIT flows. `scripts/run_capture.py` does the same with **real packets** from your own network: it builds flow records as the packets arrive and hands them to the same agents. Containment is still simulated.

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
python scripts/run_platform.py --network lab1 --runs outputs/live_stream
```

`--list` shows the interface names. If Windows asks whether Python may accept connections, allow it for **private** networks. Leave out `--rules-only` once the trained model is at `outputs/malak_random_forest.joblib`. Use a new `--network` name for every run.

On laptop A, one scenario at a time:

```powershell
python lab_traffic.py normal --target 192.168.43.20
```

Open the dashboard at http://127.0.0.1:8501, page **Live Feed**. Stop the capture with Ctrl+C; it writes `capture_summary.json` and the reports.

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

Measured on 25 December 2026 between two isolated virtual machines (Linux network namespaces) with real packets, `--rules-only`. **It has not been run on two Windows laptops yet.**

| Scenario | Flows | Alerts | Technique | Severity |
|---|---:|---:|---|---|
| `normal` | 21 | 0 | none | none |
| `scan` | 31 | 21 | T1595 (weak) | Low |
| `dns-large` | 41 | 39 | T1048 (weak) | Low |
| `dns-flood` | 1,101 | 100 | T1048 (weak) | Low |
| `slow-scan` | 7 | 0 | none | none |
| `login` | 41 | 0 | none | none |

Each run has one flow more than its scenario because the script first asks the target whether it is the lab machine. A real `nmap -sT` scan of 1,000 ports was captured completely in three of three runs (2,000 of 2,000 packets). Commands: `run_capture.py --iface <interface> --only <A> --rules-only --minutes <m>` on the target and `lab_traffic.py <scenario> --target <B>` on the other machine.

## Limits

* **Random Forest scores are not validated on this traffic.** The forest was trained on AIT networks. The three rules are what this demo shows.
* **Alerts wait for the flow to finish**: at once for a refused port, about 0.3 s after a DNS answer, 2 s for an unanswered port. An open connection is scored after `--max-wait` seconds (default 5) with its totals so far, and can hold back later flows for that long, because the agents need flows in start order. Such a flow is shorter than its AIT equivalent.
* IPv4 TCP and UDP only.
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
