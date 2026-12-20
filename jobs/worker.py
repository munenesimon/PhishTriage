"""Background enrichment worker: one daemon thread per process, backed by the SQLite job table.

* The UI never waits on a provider: it creates a job and polls its status.
* Jobs survive restarts: on start, jobs left 'running' are re-queued (lookups are idempotent thanks to the cache)
  up to a retry limit.
* A provider outage, bad key or rate limit never stops local analysis: failures are recorded per indicator.
* Streamlit re-runs the script constantly, so get_worker() hands back a process-wide singleton (create it from
  st.cache_resource) and never starts a second thread for the same repository.
"""
from __future__ import annotations

import importlib
import logging
import threading
from typing import Any, Callable

from config.logging_setup import redact
from config.settings import Settings
from config.user_config import UserConfig, load_user_config
from database.repository import Repository
from integrations.base import Provider
from integrations.manager import EnrichmentManager, EnrichmentPlan

log = logging.getLogger("phishtriage.worker")
ProviderFactory = Callable[[UserConfig], tuple[dict[str, Provider], dict[str, str]]]


class EnrichmentWorker:
    def __init__(self, settings: Settings, repo: Repository, provider_factory: ProviderFactory, poll_seconds: float = 1.0):
        self.settings, self.repo, self.factory, self.poll = settings, repo, provider_factory, poll_seconds
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # ---------------------------------------------------------------- one job
    def process_one(self) -> bool:
        job = self.repo.claim_next_job()
        if job is None:
            return False
        job_id = job["id"]
        try:
            self._run_job(job)
        except Exception as exc:                          # never let a job kill the worker or leak details
            log.error("Job %s failed: %s", job_id, redact(f"{type(exc).__name__}: {exc}")[:300])
            self.repo.finish_job(job_id, "failed", error=redact(f"{type(exc).__name__}: {exc}")[:300])
        return True

    def _run_job(self, job: dict[str, Any]) -> None:
        job_id, inv_id = job["id"], job["investigation_id"]
        user = load_user_config(self.settings.data_dir)
        plan = EnrichmentPlan.from_dict(job["plan"])
        providers, _unavailable = self.factory(user)
        manager = EnrichmentManager(self.repo, providers, user.cache_ttl_hours)
        result = manager.run(plan.items, progress=lambda d, t: self.repo.update_progress(job_id, d, t),
                             cancelled=lambda: self.repo.is_cancel_requested(job_id))
        self.repo.save_observations(inv_id, result.observations)
        # Look the function up on every job: the app reloads changed modules, and a thread that imported reassess at
        # start-up would otherwise keep scoring with the old code until the app is restarted.
        importlib.import_module("engine.enrichment").reassess(self.repo, self.settings, inv_id)
        ok = sum(1 for o in result.observations if o["verdict"] != "error")
        errors = len(result.observations) - ok
        status = ("cancelled" if result.summary["cancelled"] else "completed" if errors == 0
                  else "partial" if ok else "failed")
        self.repo.finish_job(job_id, status, summary=result.summary)
        log.info("Job %s finished: %s (%d ok, %d errors)", job_id, status, ok, errors)

    # ----------------------------------------------------------------- thread
    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        requeued, failed = self.repo.recover_interrupted_jobs()
        if requeued or failed:
            log.warning("Recovered interrupted jobs: %d re-queued, %d failed", requeued, failed)
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="phishtriage-enrichment", daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                did = self.process_one()
            except Exception:
                log.exception("Worker loop error")
                did = False
            if not did:
                self._stop.wait(self.poll)

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout)

    @property
    def alive(self) -> bool:
        return bool(self._thread and self._thread.is_alive())


_WORKERS: dict[int, EnrichmentWorker] = {}
_LOCK = threading.Lock()


def get_worker(settings: Settings, repo: Repository, provider_factory: ProviderFactory, poll_seconds: float = 1.0,
               start: bool = True) -> EnrichmentWorker:
    with _LOCK:
        w = _WORKERS.get(id(repo))
        if w is None:
            w = _WORKERS[id(repo)] = EnrichmentWorker(settings, repo, provider_factory, poll_seconds)
        if start:
            w.start()
        return w
