import os
from pathlib import Path
import threading
import types
import unittest
from unittest.mock import patch

from pipeline import scheduler


class SchedulerTests(unittest.TestCase):
    def test_scheduler_seeds_once_and_runs_periodically_until_stopped(self):
        stop_event = threading.Event()
        wait_calls = []

        def _fake_wait(timeout=None):
            wait_calls.append(timeout)
            # Stop after 2nd scheduled wait -> 2 pipeline runs total
            if len(wait_calls) >= 2:
                stop_event.set()
            return stop_event.is_set()

        fake_result = types.SimpleNamespace(report={"overall_severity_level": 2, "findings": []})

        with patch.object(scheduler, "seed_sboms", return_value=[{"name": "app"}]) as mocked_seed, \
             patch.object(scheduler, "run_pipeline", return_value=fake_result) as mocked_run, \
             patch.object(scheduler, "claim_next_pipeline_run", return_value=None), \
             patch.object(scheduler.time, "monotonic", side_effect=[0, 0, 601, 601, 601, 1202]), \
             patch.object(stop_event, "wait", side_effect=_fake_wait):
            rc = scheduler.run_scheduler(
                interval_seconds=600,
                poll_seconds=600,
                seed=True,
                seed_dir=Path("/tmp/sboms"),
                hours=24,
                out_dir=Path("/tmp/out"),
                stop_event=stop_event,
            )

        self.assertEqual(rc, 0)
        # Seeded only once on startup
        self.assertEqual(mocked_seed.call_count, 1)
        # Pipeline executed twice, waiting 600s between runs
        self.assertEqual(mocked_run.call_count, 2)
        self.assertEqual(wait_calls, [600, 600])

    def test_scheduler_executes_claimed_manual_trigger_and_records_completion(self):
        stop_event = threading.Event()
        manual_job = {
            "id": "job-1",
            "_raw_id": "job-1",
            "status": "running",
            "hours": 24,
            "use_cache": False,
            "skip_incomplete": True,
            "requested_by": "frontend",
        }
        fake_result = types.SimpleNamespace(
            cves=[{"cve_id": "CVE-1"}],
            matches={"summary": {"matches": 3}, "matches": []},
            report={"overall_severity_level": 4, "findings": [{"cve_id": "CVE-1"}]},
            upload_response={"name": "rep-1", "skipped": False},
        )

        def _stop_after_manual(*args, **kwargs):
            stop_event.set()
            return True

        with patch.object(scheduler, "seed_sboms", return_value=[]), \
             patch.object(scheduler, "run_pipeline", return_value=fake_result) as mocked_run, \
             patch.object(scheduler, "claim_next_pipeline_run", side_effect=[manual_job, None]), \
             patch.object(scheduler, "finish_pipeline_run") as mocked_finish, \
             patch.object(stop_event, "wait", side_effect=_stop_after_manual):
            rc = scheduler.run_scheduler(interval_seconds=600, poll_seconds=3, stop_event=stop_event)

        self.assertEqual(rc, 0)
        self.assertEqual(mocked_run.call_count, 2)  # initial scheduled + manual trigger
        self.assertFalse(mocked_run.call_args_list[1].kwargs["use_cache"])
        mocked_finish.assert_called_once()
        self.assertEqual(mocked_finish.call_args.kwargs["status"], "completed")
        self.assertEqual(mocked_finish.call_args.kwargs["summary"]["matches"], 3)

    def test_scheduler_survives_pipeline_error_and_continues_next_cycle(self):
        stop_event = threading.Event()
        wait_calls = []

        def _fake_wait(timeout=None):
            wait_calls.append(timeout)
            if len(wait_calls) >= 2:
                stop_event.set()
            return stop_event.is_set()

        fake_result = types.SimpleNamespace(report={"overall_severity_level": 1, "findings": []})

        with patch.object(scheduler, "seed_sboms", return_value=[]), \
             patch.object(
                 scheduler, "run_pipeline", side_effect=[RuntimeError("transient error"), fake_result]
             ) as mocked_run, \
             patch.object(scheduler, "claim_next_pipeline_run", return_value=None), \
             patch.object(scheduler.time, "monotonic", side_effect=[0, 0, 601, 601, 601, 1202]), \
             patch.object(stop_event, "wait", side_effect=_fake_wait):
            rc = scheduler.run_scheduler(interval_seconds=600, poll_seconds=600, stop_event=stop_event)

        self.assertEqual(rc, 0)
        self.assertEqual(mocked_run.call_count, 2)

    def test_parser_defaults_to_600_seconds_and_respects_env(self):
        with patch.dict(os.environ, {}, clear=True):
            args = scheduler.build_parser().parse_args([])
            self.assertEqual(args.interval, 600)
            self.assertFalse(args.no_seed)
            self.assertTrue(args.skip_incomplete)

        with patch.dict(
            os.environ,
            {"PIPELINE_INTERVAL_SECONDS": "300", "SEED_SBOMS": "false", "PIPELINE_HOURS": "48"},
            clear=True,
        ):
            args = scheduler.build_parser().parse_args([])
            self.assertEqual(args.interval, 300)
            self.assertTrue(args.no_seed)
            self.assertEqual(args.hours, 48)


if __name__ == "__main__":
    unittest.main()
