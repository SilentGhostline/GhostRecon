# -*- coding: utf-8 -*-
"""
job_manager.py — GhostRecon
Esecuzione asincrona di tool in background con ThreadPoolExecutor.
Gestione coda, stato live, kill/pause/resume, ETA.
"""

import threading
import subprocess
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, Future
from datetime import datetime
from pathlib import Path
from typing import Optional, Callable

from modules.output.ui import (
    section, info, ok, warn, err, found, print_jobs_bar,
    C, Y, G, R, M, W, BOLD, RST, DIM, ask_choice, pause
)


# ──────────────────────────────────────────────────────────────────────────────
# JOB STATES
# ──────────────────────────────────────────────────────────────────────────────
QUEUED  = "QUEUED"
RUNNING = "RUNNING"
DONE    = "DONE"
FAILED  = "FAILED"
KILLED  = "KILLED"


class Job:
    def __init__(self, name: str, cmd: str, out_file: Path,
                 timeout: int = 1800, on_complete: Optional[Callable] = None):
        self.id         = str(uuid.uuid4())[:8].upper()
        self.name       = name
        self.cmd        = cmd
        self.out_file   = out_file
        self.timeout    = timeout
        self.on_complete= on_complete       # callback(job) quando finisce
        self.status     = QUEUED
        self.started_at : Optional[float] = None
        self.finished_at: Optional[float] = None
        self.proc       : Optional[subprocess.Popen] = None
        self.output     : str = ""
        self.findings   : str = ""
        self._lock      = threading.Lock()
        self._fh        = None

    @property
    def elapsed(self) -> str:
        if not self.started_at:
            return ""
        end = self.finished_at or time.time()
        secs = int(end - self.started_at)
        m, s = divmod(secs, 60)
        return f"{m}m {s:02d}s"

    def kill(self):
        with self._lock:
            if self.proc and self.proc.poll() is None:
                self.proc.kill()
                self.status = KILLED
                ok(f"Job [{self.id}] {self.name} — KILLED")

    def to_dict(self) -> dict:
        return {
            "id":      self.id,
            "name":    self.name,
            "status":  self.status,
            "elapsed": self.elapsed,
            "findings":self.findings,
        }


# ──────────────────────────────────────────────────────────────────────────────
# JOB MANAGER
# ──────────────────────────────────────────────────────────────────────────────
class JobManager:
    """
    Gestore centrale dei job in background.
    Usa ThreadPoolExecutor con max_workers configurabili.
    """

    def __init__(self, max_workers: int = 4, db=None):
        self.max_workers = max_workers
        self.db          = db
        self._executor   = ThreadPoolExecutor(max_workers=max_workers)
        self._jobs       : dict[str, Job]    = {}
        self._futures    : dict[str, Future] = {}
        self._lock       = threading.Lock()

    # ── Submit ────────────────────────────────────────────────────────────────
    def submit(self, name: str, cmd: str, out_file: Path,
               timeout: int = 1800, on_complete: Optional[Callable] = None) -> Job:
        """
        Sottomette un nuovo job in background.
        Ritorna immediatamente con il Job object.
        """
        job = Job(name=name, cmd=cmd, out_file=out_file,
                  timeout=timeout, on_complete=on_complete)
        with self._lock:
            self._jobs[job.id] = job

        future = self._executor.submit(self._run_job, job)
        with self._lock:
            self._futures[job.id] = future

        ok(f"Job [{job.id}] avviato in background: {Y}{name}{RST}")
        info(f"  Output → {DIM}{out_file}{RST}")

        if self.db:
            self.db.upsert_job(
                job_id=job.id, name=name, cmd=cmd, status=QUEUED
            )

        return job

    def _run_job(self, job: Job):
        """Worker thread che esegue il job."""
        job.started_at = time.time()
        job.status     = RUNNING

        if self.db:
            self.db.upsert_job(
                job_id=job.id, name=job.name, status=RUNNING,
                started=datetime.now().isoformat()
            )

        try:
            job._fh = open(job.out_file, "w", encoding="utf-8", errors="replace")
            job.proc = subprocess.Popen(
                job.cmd, shell=True,
                stdout=job._fh, stderr=job._fh,
                text=True
            )

            try:
                job.proc.wait(timeout=job.timeout)
            except subprocess.TimeoutExpired:
                job.proc.kill()
                job.proc.wait()
                job.status = FAILED
                job.findings = "TIMEOUT"
            else:
                if job.status != KILLED:
                    job.status = DONE if job.proc.returncode == 0 else FAILED

        except Exception as ex:
            job.status   = FAILED
            job.findings = str(ex)
        finally:
            if job._fh:
                job._fh.close()
            job.finished_at = time.time()

        # Leggi output per findings
        try:
            if job.out_file.exists():
                job.output = job.out_file.read_text(encoding="utf-8", errors="replace")
                _count = _quick_count(job.output)
                if _count:
                    job.findings = _count
        except Exception:
            pass

        status_color = G if job.status == DONE else (Y if job.status == KILLED else R)
        print(f"\n  {status_color}[JOB {job.id}]{RST} {job.name} → {status_color}{job.status}{RST} ({job.elapsed})")
        if job.findings:
            print(f"  {DIM}  findings: {job.findings}{RST}")

        if self.db:
            self.db.upsert_job(
                job_id=job.id, name=job.name, status=job.status,
                finished=datetime.now().isoformat(),
                output=job.output[:2000] if job.output else None,
                findings=job.findings
            )

        if job.on_complete and job.status == DONE:
            try:
                job.on_complete(job)
            except Exception:
                pass

    # ── Status / Control ──────────────────────────────────────────────────────
    def list_jobs(self) -> list[Job]:
        with self._lock:
            return list(self._jobs.values())

    def active_jobs_summary(self) -> list[dict]:
        """Ritorna lista dict per print_jobs_bar."""
        with self._lock:
            return [j.to_dict() for j in self._jobs.values()
                    if j.status in (QUEUED, RUNNING)]

    def get_job(self, job_id: str) -> Optional[Job]:
        return self._jobs.get(job_id.upper())

    def kill_job(self, job_id: str):
        job = self.get_job(job_id)
        if job:
            job.kill()
        else:
            err(f"Job {job_id} non trovato.")

    def wait_all(self, timeout: float = None):
        """Attende completamento di tutti i job."""
        start = time.time()
        while True:
            active = [j for j in self.list_jobs() if j.status in (QUEUED, RUNNING)]
            if not active:
                break
            if timeout and (time.time() - start) > timeout:
                warn("Timeout wait_all raggiunto.")
                break
            time.sleep(2)

    def print_status(self):
        """Stampa tabella completa dei job."""
        section("JOB MANAGER — Stato")
        jobs = self.list_jobs()
        if not jobs:
            warn("Nessun job avviato in questa sessione.")
            return

        print(f"  {'ID':<10} {'NOME':<32} {'STATO':<10} {'TEMPO':<10} {'FINDINGS'}")
        print(f"  {'─'*8} {'─'*30} {'─'*8} {'─'*8} {'─'*20}")
        for j in jobs:
            if j.status == DONE:
                sc = G
            elif j.status == RUNNING:
                sc = C
            elif j.status == FAILED:
                sc = R
            elif j.status == KILLED:
                sc = Y
            else:
                sc = DIM
            print(f"  {sc}[{j.id}]{RST} {j.name[:30]:<30} {sc}{j.status:<8}{RST}  {j.elapsed:<8}  {DIM}{j.findings[:30]}{RST}")

    def interactive_menu(self):
        """Sottomenu interattivo gestione job."""
        while True:
            section("JOB MANAGER")
            self.print_status()

            opts = [
                ("Mostra output di un job",   "Leggi file output"),
                ("Kill un job",               "Termina processo in background"),
                ("Attendi tutti i job",       "Blocca finché non finiscono tutti"),
                ("Refresh",                   "Aggiorna stato"),
            ]
            from modules.output.ui import print_menu
            print_menu("Azioni", opts, back=True)
            c = ask_choice("Scelta", 4)
            if c == 0:
                break
            elif c == 1:
                jid = input(f"  {C}❯{RST} ID job: ").strip().upper()
                job = self.get_job(jid)
                if job and job.out_file.exists():
                    content = job.out_file.read_text(errors="replace")
                    print(content[-3000:] if len(content) > 3000 else content)
                    pause()
                else:
                    err("Job non trovato o output non disponibile.")
            elif c == 2:
                jid = input(f"  {C}❯{RST} ID job da killare: ").strip()
                self.kill_job(jid)
            elif c == 3:
                info("Attendo tutti i job...")
                self.wait_all(timeout=3600)
                ok("Tutti i job completati.")
                pause()

    def shutdown(self):
        self._executor.shutdown(wait=False, cancel_futures=True)


def _quick_count(output: str) -> str:
    """Stima veloce del numero di findings nell'output."""
    lines = output.count("\n")
    open_ports = output.lower().count("/tcp")
    paths = output.lower().count("200 ok") + output.lower().count("status: 200")
    if open_ports:
        return f"{open_ports} porte"
    if paths:
        return f"{paths} path"
    if lines > 10:
        return f"{lines} righe"
    return ""
