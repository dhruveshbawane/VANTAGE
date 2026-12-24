"""Checks that nothing of the campaign is left. Asks every machine; assumes nothing."""
import sys

def check(ctx):
    """[(what, state, detail)] with state CLEAN, LEFTOVER, UNKNOWN (used, but no answer) or NOT CHECKED (not used and no answer)."""
    rows = []
    ready = [n for n in ("win10",) if ctx.workstation == "win11" and not ctx.machines[n].target_only]      # in a run on Windows 10 it already has the place of "win11"
    for name in ("dc", "win11", *ready, "linux", "kali"):
        machine = ctx.machines[name]
        label = "Kali" if name == "kali" else machine.alias
        used = any(name in s.machines and ctx.step(s.name).get("attempts") for s in ctx.steps)
        if not machine.address or (name == "kali" and not used):
            rows.append((label, "NOT CHECKED", "not used in this campaign"))
            continue
        try:
            found = machine.check(ctx.new_id("check"))
            rows.append((label, "LEFTOVER" if found["leftovers"] else "CLEAN", ", ".join(found["leftovers"]) or ("asked: no test firewall rule; files and accounts are not checked here" if name in ("linux", "kali") else "asked: no test account, group, task, service or firewall rule")))
        except Exception as error:
            asked = ctx.step("domain_session").get("dc_clean") if name == "dc" else None
            if asked and not ctx.port_open(machine.address, 445):      # off, as an unlicensed server is after 60 minutes; its only test ended before
                rows.append((label, "CLEAN", f"asked at {asked}, right after its only test: no leftovers. Switched off since then"))
                continue
            rows.append((label, "UNKNOWN" if used else "NOT CHECKED", str(error) if used else f"not used in this campaign ({error})"))
    if ctx.step("iis_install").get("installed"):
        opened = ctx.port_open(ctx.machines["win11"].address, 80)
        rows.append(("Web server port of " + ctx.machines["win11"].alias, "LEFTOVER" if opened else "CLEAN", "port 80 answers" if opened else "port 80 is closed for the SIEM too"))
    code, output = ctx.local([sys.executable, str(ctx.root / "scripts/authorised-scanners.py")], "cleanup-scanners", 60)
    clean = code == 0 and "authorised, until" not in output
    rows.append(("Scanner authorisations", "CLEAN" if clean else "LEFTOVER", output.strip().splitlines()[-1] if output.strip() else "no answer"))
    return rows

def remove(ctx):
    """Safe to repeat. Removes only objects with the fixed test names; IIS and the scanner list have their own steps."""
    for name in [n for n in ("dc", "win11", "win10", "linux") if not ctx.machines[n].target_only]:
        machine = ctx.machines[name]
        try:
            job = ctx.new_id("cleanup")
            machine.start(job, "cleanup")
            ctx.log(f"{name}: {machine.wait(job, 120, 2).get('log', '').splitlines()[:-1] or 'nothing to remove'}")
        except Exception as error:
            ctx.log(f"{name}: not reached: {error}")
