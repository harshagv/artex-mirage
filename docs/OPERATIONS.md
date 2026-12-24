# Running the honeypot day to day

`scripts/honeypot.sh` runs `deceptiond` as a background service. Each command
is also a `make` target; `make start` and `make restart` build first.

| Command | What it does |
|---|---|
| `make start` | Starts the decoys of `decoys.conf` and prints each address. The first start writes that file |
| `make status` | Whether it is running, and whether the evidence log is intact. Exits 1 if either is not so |
| `make console` | The read-only dashboard on `http://127.0.0.1:8790/`, until Ctrl+C |
| `make report` | A report on everything in the current log, in `reports/`, with `latest.md` naming the newest |
| `make restart` | Applies a change to `decoys.conf`, or an upgrade |
| `make archive` | Stops, verifies, writes a last report, moves the log to `archive/`, and starts a new one |
| `make stop` | Stops it. Everything recorded is kept |

Its data is in `~/.local/share/artex-mirage/honeypot`, outside the checkout,
readable by you alone. Set `MIRAGE_HOME` for another place, or to run a second
honeypot with ports of its own. **The evidence log holds every password anyone
tried**, so treat the directory, and any backup of it, as a credential store.
Reports and the console leave passwords out.

## Choosing decoys

`decoys.conf` has one `deceptiond` flag per line. It starts with SSH and the
leaky billing site, both on `127.0.0.1`; the other nine are there, commented
out. Edit it, then `make restart`. A mistake the script can see is reported
before the running honeypot is stopped. `-ssh-addr` is required, because
`deceptiond` without it opens SSH on every network interface.

## A routine

- **Daily:** `make status` and `make report`. In the report, start with
  *Planted credentials*: one that came back was read from one decoy and used on
  another, which no passer-by does by chance.
- **Monthly, or when `status` shows a large log:** `make archive`. A report
  covers the whole current log and reads all of it, so archiving also sets the
  period a report covers. Nothing deletes old archives; that is yours to decide.
- **To upgrade:** `git pull && make verify && make restart`. `make verify`
  attacks the new build on ports of its own and never touches your evidence.
  A dated copy of each check is kept in `.state/checks`.

With cron, using the scripts directly because cron has no `go` on its path:

```cron
@reboot    $HOME/artex-mirage/scripts/honeypot.sh start
0 7 * * *  $HOME/artex-mirage/scripts/honeypot.sh report
*/15 * * * * $HOME/artex-mirage/scripts/honeypot.sh status >/dev/null || echo "honeypot needs attention" | mail -s honeypot you@example.com
```

Change the path and address to yours. On macOS, cron may not read a checkout in
Documents, Desktop or Downloads. Nothing restarts the honeypot if it dies
between reboots; `status` is how you find out.

## If the evidence does not verify

`status` says `EVIDENCE` and names the first bad record, `start` refuses to add
to the log, and `archive` leaves it in place. Copy the whole directory
somewhere else before you do anything, then compare it with your backup. To
carry on meanwhile, start with a new `MIRAGE_HOME`.

`head.json` is what shows that a log was cut short or rewritten from some point
on. Someone who can write to the directory can change both, so copy
`head.json` to another machine as often as you want that protection.

## Before you expose it

The defaults reach this machine only. This project has been tested on loopback
and on isolated lab networks, **not on the internet**. If you give a decoy
another address:

- use a machine, or a VM, that holds nothing else, on a network segment from
  which it cannot reach your real systems;
- run it as a user of its own, never as root, and keep the ports above 1024,
  redirecting 22 or 80 at the firewall;
- never point a real user or service at it, or give it a real password;
- check that you may record what people send you, passwords included;
- keep `-mcp-addr` and `-control-addr` off any address an attacker can reach.

## The checks, and their earlier names

| Command | What it proves | Was |
|---|---|---|
| `make verify` | The next two, in turn | |
| `make verify-detection` | Seven known attacks are caught, classified and reported | `make demo1` |
| `make verify-credentials` | A planted credential is followed to where it is used | `make demo6` |
| `make verify-isolation` | The three lab environments reach only what they should (Docker) | `make demo5` |
| `make verify-artex-lab` | The same, with ARTEX in the lab | `make demo5-artex` |
| `scripts/lab.sh injection-task` | Creates ARTEX's prompt injection task | `lab.sh demo2-task` |
| `scripts/lab.sh scope-guardrail` | Tests ARTEX's limit on a company's scope | `lab.sh demo3-find` |
| `scripts/lab.sh decoys-task` | Sets ARTEX on the decoys | `lab.sh demo4-task` |

`VERIFY_DIR` replaces `DEMO1_DIR` and `DEMO6_DIR`, and is optional: each run
gets a dated directory in `.state/checks`, and `latest` names the newest. The
write-ups in this folder still say Demo 1 to Demo 6, the plan's names for the
exercises.
