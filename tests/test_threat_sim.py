import unittest

from threat_sim.cli import main as cli_main
from threat_sim.mock_target import start_sandbox_target
from threat_sim.simulator import run_simulation, validate_target_scope


class ThreatSimulatorTests(unittest.TestCase):
    def test_refuses_external_target_without_explicit_flag(self) -> None:
        with self.assertRaises(PermissionError):
            validate_target_scope("https://api.example.com", allow_external=False)

    def test_hardened_sandbox_passes_all_scenarios(self) -> None:
        with start_sandbox_target(profile="hardened") as (url, _):
            report = run_simulation(url)
        self.assertEqual(report.resilience_score, 100)
        self.assertEqual(report.overall_posture, "HARDENED")
        self.assertEqual(report.scenarios_failed, 0)

    def test_vulnerable_sandbox_flags_exposed_endpoints(self) -> None:
        with start_sandbox_target(profile="vulnerable") as (url, _):
            report = run_simulation(url)
        self.assertEqual(report.overall_posture, "VULNERABLE")
        self.assertGreater(report.scenarios_failed, 0)

    def test_cli_lab_exit_codes(self) -> None:
        self.assertEqual(cli_main(["lab", "--profile", "hardened"]), 0)
        self.assertEqual(cli_main(["lab", "--profile", "vulnerable"]), 1)


if __name__ == "__main__":
    unittest.main()
