# Live presentation guide

## Before the day (once)

1. Double-click **`Start-SentinelAI.bat`**. If Python packages are missing it asks once whether to install them.
2. While there is no administrator, the browser opens a page to create the first one. Everything about accounts happens on the website. An account made with the older `create_admin.py` keeps working and is an administrator.
3. Optional: accounts in the cloud with Supabase, see [`SUPABASE_SETUP.md`](SUPABASE_SETUP.md).

On the **other device**, copy the one file `scripts/lab_traffic.py`. It needs Python and nothing else.

Rehearse the whole thing once on the network you will use.

## Start

1. Double-click **`Start-SentinelAI.bat`**. The dashboard and both APIs start as a normal user.
2. Windows asks whether Python may make changes. Say yes. This opens only the **capture helper**, in its own window. If you said no, an administrator can press **Start the capture helper** on the Live Monitor.
3. Sign in. Live Mode opens on the **Live Monitor**.
4. The first time, enter the address of the **other** device under **Device to watch**. A Windows box asks for a Yes on this laptop. Only this address is captured, and only it can ever be blocked. It is remembered.

Leave both windows open. Always stop a capture with **Stop monitoring**: closing the helper with X can leave the block rule in Windows Firewall (see "If something goes wrong").

## The demonstration

| Step | Do | Say |
|---|---|---|
| 1 | Live Monitor: all checks are green, press **Start monitoring** | The robots wake up. The dashboard only asks; a separate helper with Administrator rights captures |
| 2 | Press **Present** for the full-screen view | Everything on this page comes from stored records. "Not recorded" means exactly that |
| 3 | Other device: `python lab_traffic.py normal --target <this laptop>` | Green: normal traffic. The robots watch and stay calm |
| 4 | Other device: `python lab_traffic.py scan --target <this laptop>` | Each envelope between two robots is one real message. Detection raises alerts, Investigation keeps them in **one** incident |
| 5 | Watch **Automatic response**. Run `normal` once more on the other device: it gets no answer | Decision, request and installed rule are three different records. "Verified" appears only when traffic that was answered before is no longer answered |
| 6 | **Why did this happen?** | Severity is Medium because the scan rule **and** the trained model agree on at least 10 different targets. It still says "not a confirmed attack": nobody reviewed a log |
| 7 | Click a robot | Its task, input, last decision, reason, processing time and messages |
| 8 | **Undo block**, click again to confirm | The administrator stays in control, and the undo is recorded under that name |
| 8b | Optional, in a new session: `python lab_traffic.py dns-large --target <this laptop>`, then **Approve block** | Severity stays Low, so the agent only **proposes** the block and waits for an administrator. That is how normal traffic is protected |
| 9 | **Stop monitoring**, click again to confirm, then **Attack history** | The robots go to sleep. The attack is now history, with its evidence, and can be replayed |

Wait 5 minutes between two scenarios, or start a new session: the detection windows look back 5 minutes.

## Three environments, never mixed

| | What it is | Start |
|---|---|---|
| **Demo** | 32 invented flows, prerecorded. Actions are simulated | `Start-SentinelAI.bat`, switch to **Demo**, press **Replay** (about 45 seconds, the same every time) |
| **FOX replay** | recorded public AIT dataset, held-out test data. Actions are simulated | close SentinelAI, then `Open-FOX-Replay.bat` |
| **Live** | packets of the one watched device, real Windows Firewall | `Start-SentinelAI.bat` |

The measured quality of the detector is on **System, Model evaluation**.

## If something goes wrong

* **The Wi-Fi does not work.** Open **Attack history** and press **Replay** next to an attack. It plays the recorded events of that real run and is labelled as a replay all the time.
* **The capture helper is not running.** Press **Start the capture helper** on the Live Monitor, or double-click `Start-Capture-Helper.bat`.
* **"Removal not confirmed".** The capture was killed while a rule was active. In PowerShell as Administrator: `python scripts/run_capture.py --clear-firewall`. It removes only the rules named `SentinelAI-lab-block`.
* **No traffic arrives.** University networks often isolate devices from each other. Use a phone hotspot. Check **Device to watch**.
* **The other device says the target is not prepared.** Allow Python for private networks when Windows asks, and use the address of this laptop.
* **The device stays "not measured" after a port scan.** A scan mostly tries ports that never answered, so silence proves nothing. Run `normal` once more while the block is active.

## What to be honest about

* T1048 or T1595 is a **hypothesis with weak evidence**, not a confirmed attack.
* The Random Forest was trained on recorded AIT networks. Its scores are not validated on your Wi-Fi traffic. The three rules carry the live demonstration.
* About two seconds of the detection latency is waiting for a connection to finish before it can be scored.
* Normal traffic raises alerts too: in the audit 80 of 141 ordinary web and DNS flows did. None was blocked. A device is red only when the severity is above Low; otherwise it is orange, "Suspicious, not confirmed".
* The login travels over plain HTTP and is meant for this laptop only (127.0.0.1).

## The old commands still work

```powershell
python scripts/run_capture.py --iface "Wi-Fi" --only 192.168.1.4 --network test3 --respond firewall   # as Administrator
python scripts/run_platform.py --init-demo --network test3 --runs outputs/live_stream
```

A capture started in another window is found and followed automatically.
