# -*- coding: utf-8 -*-
"""Unit tests for the DACTF coordinator; no network or model calls."""
import unittest

from swarm import run_swarm, session_id, route_experts, extract_evidence, build_task_graph, ready_task_ids, pretest_candidate_hint, adaptive_solver_count, SwarmConfig, SwarmResult, verified_submission_candidate


class SwarmTests(unittest.TestCase):
    def test_solver_branches_execute_concurrently(self):
        import threading
        barrier = threading.Barrier(2, timeout=3)
        started = []

        def runner(agent, prompt, model, timeout, session):
            if "[ROLE: SOLVER" in prompt:
                started.append(prompt.split("[ROLE: ", 1)[1].split("]", 1)[0])
                barrier.wait()
                return "flag{parallel}", "parallel branch evidence", session
            if "[ROLE: VERIFIER]" in prompt:
                return None, "VERDICT: VERIFIED\nreproduced", session
            return None, "recon", session

        result = run_swarm("parallel-test", "ctf-misc", "ordinary misc task",
                           "test/model", 10, runner)
        self.assertTrue(result.verified)
        self.assertEqual(len(started), 2)
        self.assertEqual(set(started), {"SOLVER", "SOLVER-ALT"})

    def test_verifier_uses_reserved_runner_when_available(self):
        calls = {"solver": 0, "verifier": 0}

        def runner(agent, prompt, model, timeout, session):
            role = prompt.split("[ROLE: ", 1)[1].split("]", 1)[0]
            if role.startswith("SOLVER"):
                calls["solver"] += 1
                return "flag{reserved}", "solver evidence", session
            return None, "recon", session

        def verifier_runner(agent, prompt, model, timeout, session):
            calls["verifier"] += 1
            return None, "VERDICT: VERIFIED\\nindependent reproduction", session

        runner.verifier_runner = verifier_runner
        result = run_swarm("reserved-verifier", "ctf-misc", "ordinary misc task",
                           "test/model", 10, runner)
        self.assertTrue(result.verified)
        self.assertGreaterEqual(calls["verifier"], 1)

    def test_one_solver_exception_does_not_cancel_other_branch(self):
        def runner(agent, prompt, model, timeout, session):
            if "[ROLE: SOLVER]" in prompt:
                raise RuntimeError("simulated worker crash")
            if "[ROLE: SOLVER-ALT]" in prompt:
                return "flag{survivor}", "independent evidence", session
            if "[ROLE: VERIFIER]" in prompt:
                return None, "VERDICT: VERIFIED\nreproduced", session
            return None, "recon", session

        result = run_swarm("exception-isolation", "ctf-misc", "ordinary misc task",
                           "test/model", 10, runner)
        self.assertTrue(result.verified)
        self.assertEqual(result.flag, "flag{survivor}")
        self.assertIn("AGENT_ERROR", result.transcript)

    def test_heterogeneous_models_are_routed_to_roles(self):
        seen = {}
        verifier_calls = 0

        def runner(agent, prompt, model, timeout, session):
            nonlocal verifier_calls
            role = prompt.split("[ROLE: ", 1)[1].split("]", 1)[0]
            seen.setdefault(role, []).append(model)
            if role == "SOLVER":
                return "flag{candidate}", "first route", session
            if role == "VERIFIER":
                verifier_calls += 1
                verdict = "REJECTED" if verifier_calls == 1 else "VERIFIED"
                return None, f"VERDICT: {verdict}\nindependent review", session
            if role == "RESCUE":
                return "flag{rescued}", "new independent route", session
            return None, "no candidate", session

        config = SwarmConfig(
            solver_models=("provider/model-a", "provider/model-b"),
            verifier_model="provider/verifier",
            rescue_model="provider/rescue",
        )
        result = run_swarm("model-routing", "ctf-misc", "ordinary misc task",
                           "provider/default", 10, runner, config=config)
        self.assertTrue(result.verified)
        self.assertIn("provider/model-a", seen.get("SOLVER", []))
        self.assertIn("provider/model-b", seen.get("SOLVER-ALT", []))
        self.assertEqual(seen["VERIFIER"], ["provider/verifier", "provider/verifier"])
        self.assertEqual(seen["RESCUE"], ["provider/rescue"])

    def test_swarm_handoffs_reach_solver_and_independent_verifier(self):
        class FakeBoard:
            def __init__(self):
                self.rows = []

            def publish_message(self, rel, sender, body, recipient="*", kind="update"):
                self.rows.append({"rel": rel, "sender": sender, "body": body,
                                  "recipient": recipient, "kind": kind})
                return True

            def message_brief(self, rel, recipient=None, limit=12):
                rows = [x for x in self.rows if x["rel"] == rel and
                        (recipient is None or x["recipient"] in ("*", recipient))]
                return "\n".join(x["sender"] + " -> " + x["recipient"] + ": " + x["body"]
                                 for x in rows[-limit:])

        board = FakeBoard()
        verifier_prompts = []

        def runner(agent, prompt, model, timeout, session):
            if "[ROLE: RECON]" in prompt:
                return None, "recon discovered a local RSA key", session
            if "[ROLE: SOLVER]" in prompt:
                self.assertIn("recon -> *: recon discovered a local RSA key", prompt)
                return "flag{handoff}", "solver reproduced the key relation", session
            if "[ROLE: VERIFIER]" in prompt:
                verifier_prompts.append(prompt)
                return None, "VERDICT: VERIFIED\nindependent reproduction", session
            return None, "no candidate", session

        result = run_swarm("event:handoff-test", "ctf-crypto", "RSA challenge",
                           "test/model", 10, runner, blackboard=board)
        self.assertTrue(result.verified)
        self.assertTrue(any(x["kind"] == "recon" and x["sender"] == "recon" for x in board.rows))
        self.assertTrue(any(x["recipient"] == "verifier" and x["kind"] == "solver-handoff"
                            for x in board.rows))
        self.assertIn("solver reproduced the key relation", verifier_prompts[0])

    def test_sessions_are_stable_and_isolated(self):
        self.assertEqual(session_id("challenge-1", "solver"),
                         session_id("challenge-1", "solver"))
        self.assertNotEqual(session_id("challenge-1", "solver"),
                            session_id("challenge-2", "solver"))
        self.assertNotEqual(session_id("challenge-1", "solver"),
                            session_id("challenge-1", "verifier"))

    def test_flag_requires_explicit_verifier_approval(self):
        calls = []

        def runner(agent, prompt, model, timeout, session):
            calls.append((prompt, session))
            if "[ROLE: SOLVER]" in prompt:
                return "flag{candidate}", "derived from evidence.txt", session
            if "[ROLE: VERIFIER]" in prompt:
                return None, "VERDICT: REJECTED\nmissing reproduction", session
            return None, "recon facts", session

        result = run_swarm("challenge-1", "ctf-misc", "base prompt",
                           "test/model", 30, runner)
        self.assertFalse(result.verified)
        self.assertIsNone(result.flag)
        self.assertIn("verifier", result.roles_run)
        self.assertEqual(len({sid for _, sid in calls}), len(calls))

    def test_verified_candidate_is_returned(self):
        def runner(agent, prompt, model, timeout, session):
            if "[ROLE: SOLVER]" in prompt:
                return "flag{real_candidate}", "reproduced with python solve.py", session
            if "[ROLE: VERIFIER]" in prompt:
                return None, "VERDICT: VERIFIED\nindependent reproduction passed", session
            return None, "RECON_REPORT: attachment inventory complete", session

        result = run_swarm("challenge-2", "ctf-crypto", "base prompt",
                           "test/model", 30, runner)
        self.assertTrue(result.verified)
        self.assertEqual(result.flag, "flag{real_candidate}")
        self.assertEqual(result.roles_run, ("recon", "solver", "solver-alt", "verifier"))


    def test_alternate_candidate_is_verified_before_rescue(self):
        def runner(agent, prompt, model, timeout, session):
            if "[ROLE: SOLVER]" in prompt:
                return "flag{candidate_a}", "route A evidence", session
            if "[ROLE: SOLVER-ALT]" in prompt:
                return "flag{candidate_b}", "route B evidence", session
            if "[ROLE: VERIFIER]" in prompt:
                if "flag{candidate_a}" in prompt:
                    return None, "VERDICT: REJECTED\nA did not reproduce", session
                if "flag{candidate_b}" in prompt:
                    return None, "VERDICT: VERIFIED\nB reproduced", session
            return None, "recon or rescue report", session

        result = run_swarm("challenge-3", "ctf-reverse", "base prompt",
                           "test/model", 30, runner)
        self.assertTrue(result.verified)
        self.assertEqual(result.flag, "flag{candidate_b}")
        self.assertEqual(result.roles_run, ("recon", "solver", "solver-alt", "verifier", "verifier"))


    def test_evidence_drives_cross_domain_routing(self):
        primary, secondary, routed = route_experts(
            "ctf-web", "题目附件包含 RSA public key.pem、ciphertext 和 private key"
        )
        self.assertEqual(primary, "ctf-crypto")
        self.assertEqual(secondary, "ctf-web")
        self.assertEqual(routed, ("ctf-crypto", "ctf-web"))

    def test_evidence_parser_deduplicates_and_filters_secrets(self):
        transcript = (
            "EVIDENCE: file | files/key.pem | RSA public modulus is 2048 bits | 0.95\n"
            "EVIDENCE: file | files/key.pem | RSA public modulus is 2048 bits | 0.95\n"
            "EVIDENCE: secret | .env | token=abc123 | 1.0\n"
            "EVIDENCE: answer | stdout | flag{not-for-ledger} | 1.0"
        )
        evidence = extract_evidence(transcript)
        self.assertEqual(len(evidence), 1)
        self.assertEqual(evidence[0]["kind"], "file")
        self.assertEqual(evidence[0]["confidence"], 0.95)

    def test_alternate_route_is_verified_by_other_domain(self):
        verifier_agents = []

        def runner(agent, prompt, model, timeout, session):
            if "[ROLE: SOLVER]" in prompt and "[ROLE: SOLVER-ALT]" not in prompt:
                return "flag{candidate_a}", "EVIDENCE: crypto | solve.py | candidate A derived", session
            if "[ROLE: SOLVER-ALT]" in prompt:
                return "flag{candidate_b}", "EVIDENCE: crypto | solve_alt.py | candidate B derived", session
            if "[ROLE: VERIFIER]" in prompt:
                verifier_agents.append(agent)
                if "flag{candidate_a}" in prompt:
                    return None, "VERDICT: REJECTED\nA not reproducible", session
                if "flag{candidate_b}" in prompt:
                    return None, "VERDICT: VERIFIED\nB independently reproduced", session
            return None, "recon report", session

        result = run_swarm("challenge-cross-domain", "ctf-web",
                           "RSA public key.pem ciphertext private key",
                           "test/model", 30, runner)
        self.assertTrue(result.verified)
        self.assertEqual(result.flag, "flag{candidate_b}")
        self.assertEqual(verifier_agents, ["ctf-verifier", "ctf-verifier"])
        self.assertEqual(result.routed_agents, ("ctf-crypto", "ctf-web"))


    def test_dag_enforces_recon_solver_verifier_rescue_dependencies(self):
        graph = build_task_graph(2)
        self.assertEqual(ready_task_ids(graph, set()), ("recon",))
        self.assertEqual(
            ready_task_ids(graph, {"recon"}),
            ("solver-a", "solver-b")
        )
        self.assertEqual(
            ready_task_ids(graph, {"recon", "solver-a", "solver-b"}),
            ("verifier-a", "verifier-b")
        )
        self.assertEqual(
            ready_task_ids(graph, {"recon", "solver-a", "solver-b", "verifier-a", "verifier-b"}),
            ("rescue",)
        )
        self.assertEqual(
            ready_task_ids(graph, {"recon", "solver-a", "solver-b", "verifier-a", "verifier-b", "rescue"}),
            ("rescue-verifier",)
        )

    def test_failed_route_is_suppressed_on_retry(self):
        primary, secondary, routed = route_experts(
            "ctf-web", "FAILED_ROUTE: ctf-crypto\nRSA ciphertext and PEM public key"
        )
        self.assertNotIn("ctf-crypto", routed)
        self.assertEqual(primary, "ctf-web")



    def test_rescue_is_dependency_gated_and_reverified(self):
        calls = []

        def runner(agent, prompt, model, timeout, session):
            if "[ROLE: RECON]" in prompt:
                return None, "RECON_REPORT: files inventoried", session
            if "[ROLE: SOLVER]" in prompt or "[ROLE: SOLVER-ALT]" in prompt:
                calls.append("solver")
                return None, "HANDOFF: no candidate", session
            if "[ROLE: RESCUE]" in prompt:
                calls.append("rescue")
                return "flag{rescued}", "independent rescue evidence", session
            if "[ROLE: VERIFIER]" in prompt:
                calls.append("verifier")
                return None, "VERDICT: VERIFIED\nreproduced", session
            return None, "unknown", session

        result = run_swarm("challenge-rescue", "ctf-misc", "plain attachment",
                           "test/model", 30, runner)
        self.assertTrue(result.verified)
        self.assertEqual(result.flag, "flag{rescued}")
        self.assertEqual(result.failed_agents, ("ctf-misc",))
        self.assertEqual(result.roles_run, ("recon", "solver", "solver-alt", "rescue", "verifier"))
        self.assertEqual(calls.count("rescue"), 1)
        self.assertEqual(calls.count("verifier"), 1)
        self.assertEqual(ready_task_ids(result.task_graph, {"recon"}), ("solver-a", "solver-b"))



    def test_adaptive_fanout_uses_third_solver_only_when_needed(self):
        self.assertEqual(adaptive_solver_count("ordinary misc puzzle", 3), 2)
        self.assertEqual(adaptive_solver_count("难度：困难，附件需要深入分析", 3), 3)
        self.assertEqual(adaptive_solver_count("RSA public key PEM and HTML PHP endpoint", 3), 3)
        graph = build_task_graph(3)
        self.assertEqual(
            ready_task_ids(graph, {"recon"}),
            ("solver-a", "solver-b", "solver-c")
        )



    def test_three_domain_hard_task_runs_third_specialist(self):
        agents = []

        def runner(agent, prompt, model, timeout, session):
            if "[ROLE: SOLVER" in prompt:
                agents.append(agent)
            return None, "no candidate", session

        result = run_swarm(
            "challenge-multidomain", "ctf-misc",
            "HTTP HTML PHP endpoint; RSA PEM ciphertext; APK DEX JADX",
            "test/model", 30, runner
        )
        self.assertEqual(set(agents), {"ctf-web", "ctf-crypto", "ctf-reverse"})
        self.assertIn("solver-tertiary", result.roles_run)
        self.assertEqual(len(result.routed_agents), 3)



    def test_all_candidates_use_dedicated_verifier_agent(self):
        verifier_agents = []

        def runner(agent, prompt, model, timeout, session):
            if "[ROLE: SOLVER]" in prompt:
                return "flag{candidate}", "candidate evidence", session
            if "[ROLE: VERIFIER]" in prompt:
                verifier_agents.append(agent)
                return None, "VERDICT: VERIFIED\nindependently reproduced", session
            return None, "recon report", session

        result = run_swarm("challenge-verifier", "ctf-misc", "ordinary misc puzzle",
                           "test/model", 30, runner)
        self.assertTrue(result.verified)
        self.assertEqual(verifier_agents, ["ctf-verifier"])



    def test_pretest_candidate_is_only_an_untrusted_hint(self):
        hint = pretest_candidate_hint("flag{candidate}")
        self.assertIn("未经独立验证", hint)
        self.assertIn("禁止直接提交", hint)
        self.assertIn("flag{candidate}", hint)
        self.assertIsNone(pretest_candidate_hint(None))
        self.assertIsNone(pretest_candidate_hint(""))



    def test_submission_gate_rejects_unverified_candidate(self):
        unverified = SwarmResult("flag{guess}", "", None, False, ())
        verified = SwarmResult("flag{confirmed}", "", None, True, ())
        empty_verified = SwarmResult(None, "", None, True, ())
        self.assertIsNone(verified_submission_candidate(unverified))
        self.assertEqual(verified_submission_candidate(verified), "flag{confirmed}")
        self.assertIsNone(verified_submission_candidate(empty_verified))




    def test_verified_candidate_cancels_sibling_solver_early(self):
        import threading
        cancelled = threading.Event()
        cancel_calls = []

        def runner(agent, prompt, model, timeout, session):
            role = prompt.split("[ROLE: ", 1)[1].split("]", 1)[0]
            if role == "SOLVER":
                return "flag{fast_verified}", "independent evidence from route A", session
            if role == "SOLVER-ALT":
                cancelled.wait(3)
                return None, "sibling stopped", session
            if role == "VERIFIER":
                return None, "VERDICT: VERIFIED\nindependent reproduction passed", session
            return None, "recon complete", session

        def cancel_session(session):
            cancel_calls.append(session)
            cancelled.set()
            return True

        runner.cancel_session = cancel_session
        result = run_swarm("early-stop-test", "ctf-misc", "ordinary misc task",
                           "test/model", 10, runner)
        self.assertTrue(result.verified)
        self.assertIn("sibling solvers stopped", result.reason)
        self.assertTrue(cancel_calls)
        self.assertTrue(cancelled.is_set())


if __name__ == "__main__":
    unittest.main()
