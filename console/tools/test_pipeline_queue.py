# -*- coding: utf-8 -*-
"""Regression tests for the local pipeline queue's cross-instance safety."""
import os
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pipeline


class PipelineQueueSafetyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old_db = pipeline.CTF.DB
        self.root = self.tmp.name
        pipeline.CTF.DB = os.path.join(self.root, ".console.db")
        os.makedirs(os.path.join(self.root, ".opencode", "agents"), exist_ok=True)
        with open(os.path.join(self.root, ".opencode", "agents", "ctf-commander.md"), "w", encoding="utf-8") as fh:
            fh.write("---\nname: ctf-commander\n---\n")
        pipeline.PIPE.update({"threads": [], "stop": False, "slots": 3, "root": None,
                              "procs": {}, "live": {}, "meta": {}})
        with pipeline.db() as con:
            con.execute(
                "INSERT INTO queue(name,rel,agent,status,attempts,max_attempts,created) "
                "VALUES(?,?,?,?,?,?,?)",
                ("test", "test/1", "ctf-misc", "queued", 0, 3, pipeline.now())
            )

    def tearDown(self):
        board = pipeline._SWARM_BOARDS.pop(os.path.join(self.root, ".cf_blackboard.db"), None)
        if board:
            board.close()
        pipeline.CTF.DB = self.old_db
        self.tmp.cleanup()

    def test_failed_process_launch_closes_live_metadata(self):
        from unittest.mock import patch
        row = {"id": "launch-fail", "name": "launch-fail", "agent": "ctf-misc",
               "session": "ses-launch-fail", "rel": "challenges/inbox/launch-fail"}
        log_path = os.path.join(self.root, "logs", "launch-fail.log")
        with patch.object(pipeline.CTF, "app_dir", return_value=self.root), \
             patch.object(pipeline.CTF, "opencode_bin", return_value="opencode"), \
             patch.object(pipeline.CTF, "env_with_tools", return_value={}), \
             patch.object(pipeline.subprocess, "Popen", side_effect=OSError("executable missing")):
            with self.assertRaises(OSError):
                pipeline._run_opencode(self.root, row, log_path, prompt_text="test",
                                        model_override="provider/launch-test")
        meta = pipeline.PIPE["meta"]["launch-fail"]
        self.assertIsNotNone(meta["ended"])
        self.assertEqual(meta["code"], -1)

    def test_same_model_uses_one_shared_concurrency_gate(self):
        first = pipeline._model_slot("provider/shared-model")
        second = pipeline._model_slot("provider/shared-model")
        other = pipeline._model_slot("provider/other-model")
        self.assertIs(first, second)
        self.assertIsNot(first, other)

    def test_blackboard_refreshes_retry_payload_without_touching_active_owner(self):
        board = pipeline._swarm_blackboard(self.root)
        rel = "challenges/inbox/payload-refresh"
        first = {"name": "x", "rel": rel, "agent": "ctf-misc"}
        second = {"name": "x", "rel": rel, "agent": "ctf-crypto"}
        board.enqueue_task(rel, rel, first, max_attempts=3)
        self.assertTrue(board.refresh_task_payload(rel, second, max_attempts=3))
        self.assertEqual(board.task_status(rel)["status"], "queued")
        self.assertEqual(board.claim_task("test-owner", scope=rel)["payload"]["agent"], "ctf-crypto")
        self.assertFalse(board.refresh_task_payload(rel, first, max_attempts=3))
        self.assertEqual(board.task_status(rel)["owner"], "test-owner")

    def test_manual_requeue_reclassifies_and_resets_both_retry_budgets(self):
        rel = "challenges/inbox/manual-retry"
        task_dir = os.path.join(self.root, *rel.split("/"))
        os.makedirs(os.path.join(task_dir, "files"), exist_ok=True)
        with open(os.path.join(task_dir, "题目.md"), "w", encoding="utf-8") as fh:
            fh.write("# challenge\nRSA modulus and ciphertext\n")
        with open(os.path.join(task_dir, "files", "challenge.txt"), "w", encoding="utf-8") as fh:
            fh.write("RSA private exponent and ciphertext")
        with pipeline.db() as con:
            con.execute("UPDATE queue SET name='retry-test',rel=?,agent='ctf-misc',"
                        "status='failed',attempts=3,max_attempts=3,flag='old',"
                        "started='old',finished='old',session='old-session'",
                        (rel,))
            row_id = con.execute("SELECT id FROM queue WHERE rel=?", (rel,)).fetchone()["id"]
        board = pipeline._swarm_blackboard(self.root)
        board.enqueue_task(rel, rel, {"agent": "ctf-misc"}, max_attempts=1)
        board.claim_task("old-owner", scope=rel)
        board.fail_task(rel, "old-owner", "exhausted")
        result = pipeline.requeue(self.root, row_id)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["agent"], "ctf-crypto")
        with pipeline.db() as con:
            row = con.execute("SELECT status,agent,attempts,flag,session FROM queue WHERE id=?",
                              (row_id,)).fetchone()
        self.assertEqual(row["status"], "queued")
        self.assertEqual(row["agent"], "ctf-crypto")
        self.assertEqual(row["attempts"], 0)
        self.assertEqual(row["flag"], "")
        self.assertEqual(row["session"], "")
        task = board.task_status(rel)
        self.assertEqual(task["status"], "queued")
        self.assertEqual(task["attempts"], 0)

    def test_terminal_blackboard_task_can_be_requeued_with_new_category(self):
        board = pipeline._swarm_blackboard(self.root)
        rel = "challenges/inbox/terminal-refresh"
        board.enqueue_task(rel, rel, {"agent": "ctf-misc"}, max_attempts=1)
        board.claim_task("test-owner", scope=rel)
        board.fail_task(rel, "test-owner", "failed")
        self.assertEqual(board.task_status(rel)["status"], "dead")
        self.assertTrue(board.refresh_task_payload(rel, {"agent": "ctf-crypto"}, max_attempts=3))
        self.assertEqual(board.task_status(rel)["status"], "queued")
        self.assertEqual(board.task_status(rel)["attempts"], 0)

    def test_state_marks_running_queue_rows_orphaned_without_workers(self):
        with pipeline.db() as con:
            con.execute("UPDATE queue SET status='running',started=? WHERE rel='test/1'",
                        (pipeline.now(),))
        state = pipeline.state(self.root)
        row = next(item for item in state["queue"] if item["rel"] == "test/1")
        self.assertTrue(row["orphaned"])
        self.assertEqual(state["counts"]["running"], 0)
        self.assertEqual(state["counts"]["orphaned"], 1)
        self.assertEqual(row["prog"]["orphaned"], True)

    def test_db_session_closes_connection(self):
        with pipeline.db_session() as con:
            con.execute("SELECT 1")
        with self.assertRaises(Exception):
            con.execute("SELECT 1")

    def test_claim_is_single_winner(self):
        barrier = threading.Barrier(2)
        claimed = []

        def worker():
            barrier.wait()
            claimed.append(pipeline._claim(self.tmp.name))

        threads = [threading.Thread(target=worker) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=5)

        self.assertTrue(all(not thread.is_alive() for thread in threads))
        self.assertEqual(sum(row is not None for row in claimed), 1)

    def test_provider_gate_is_shared_across_models_from_same_provider(self):
        first = pipeline._provider_slot("provider-a/model-one")
        second = pipeline._provider_slot("provider-a/model-two")
        third = pipeline._provider_slot("provider-b/model-one")
        self.assertIs(first, second)
        self.assertIsNot(first, third)

    def test_claim_consumes_attempt_at_claim_time(self):
        row = pipeline._claim(self.tmp.name)
        self.assertIsNotNone(row)
        with pipeline.db() as con:
            current = con.execute("SELECT attempts,status FROM queue WHERE id=?", (row["id"],)).fetchone()
        self.assertEqual(current["attempts"], 1)
        self.assertEqual(current["status"], "running")

    def test_expired_running_task_lease_is_recovered_without_extra_attempt(self):
        board = pipeline._swarm_blackboard(self.root)
        rel = "test/1"
        board.enqueue_task(rel, rel, {"agent": "ctf-misc"}, max_attempts=3)
        board.claim_task("crashed-worker", lease_seconds=30, scope=rel)
        with board._lock:
            board._conn.execute("UPDATE swarm_tasks SET lease_until=0 WHERE task_id=?", (rel,))
            board._conn.commit()
        self.assertEqual(board.recover_expired_task(rel), "queued")
        task = board.task_status(rel)
        self.assertEqual(task["status"], "queued")
        self.assertEqual(task["attempts"], 1)

    def test_rescue_reconciles_local_running_row_after_expired_lease(self):
        board = pipeline._swarm_blackboard(self.root)
        rel = "test/1"
        board.enqueue_task(rel, rel, {"agent": "ctf-misc"}, max_attempts=3)
        board.claim_task("crashed-worker", lease_seconds=30, scope=rel)
        with board._lock:
            board._conn.execute("UPDATE swarm_tasks SET lease_until=0 WHERE task_id=?", (rel,))
            board._conn.commit()
        with pipeline.db() as con:
            con.execute("UPDATE queue SET status='running',attempts=1 WHERE rel=?", (rel,))
        self.assertEqual(pipeline.rescue(self.root), 1)
        with pipeline.db() as con:
            row = con.execute("SELECT status,attempts FROM queue WHERE rel=?", (rel,)).fetchone()
        self.assertEqual(row["status"], "queued")
        self.assertEqual(row["attempts"], 1)

    def test_stop_keeps_worker_handles_until_they_exit(self):
        import threading
        release = threading.Event()
        worker = threading.Thread(target=release.wait, daemon=True)
        worker.start()
        pipeline.PIPE["threads"] = [worker]
        try:
            result = pipeline.stop()
            self.assertEqual(result["active_workers"], 1)
            self.assertIn(worker, pipeline.PIPE["threads"])
        finally:
            release.set()
            worker.join(timeout=2)
            pipeline.PIPE["threads"] = []

    def test_claim_refuses_exhausted_attempt_budget(self):
        with pipeline.db() as con:
            con.execute("UPDATE queue SET attempts=3,max_attempts=3,status='queued'")
        self.assertIsNone(pipeline._claim(self.tmp.name))

    def test_rescue_never_resets_an_unverified_running_owner(self):
        with pipeline.db() as con:
            con.execute(
                "UPDATE queue SET status='running',session='owned-session',attempts=1"
            )
        self.assertEqual(pipeline.rescue(self.tmp.name), 0)
        with pipeline.db() as con:
            row = con.execute("SELECT status,session FROM queue").fetchone()
        self.assertEqual(row["status"], "running")
        self.assertEqual(row["session"], "owned-session")


    def test_explicit_target_url_routes_to_web(self):
        agent, reason = pipeline.classify("challenge", "目标地址：https://authorized.example.test")
        self.assertEqual(agent, "ctf-web")
        self.assertEqual(reason, "explicit-url")

    def test_url_task_stays_web_even_when_attachment_magic_looks_misc(self):
        rel = "challenges/inbox/web-target"
        task_dir = os.path.join(self.root, *rel.split("/"))
        files_dir = os.path.join(task_dir, "files")
        os.makedirs(files_dir, exist_ok=True)
        with open(os.path.join(task_dir, "题目.md"), "w", encoding="utf-8") as fh:
            fh.write("# Web challenge\n\n## 目标地址\nhttps://authorized.example.test\n")
        with open(os.path.join(files_dir, "bundle.zip"), "wb") as fh:
            fh.write(b"PK\x03\x04dummy")
        agent = pipeline._register(self.root, rel, "web-target", "web-target")
        self.assertEqual(agent, "ctf-web")
        with pipeline.db() as con:
            row = con.execute("SELECT agent,status FROM queue WHERE rel=?", (rel,)).fetchone()
        self.assertEqual(row["agent"], "ctf-web")
        self.assertEqual(row["status"], "queued")
        board = pipeline._swarm_blackboard(self.root)
        task = board.task_status(rel)
        self.assertIsNotNone(task)
        self.assertEqual(task["status"], "queued")
        self.assertEqual(task["scope"], rel)


    def test_pipeline_invokes_real_swarm_orchestrator_and_records_agents(self):
        from unittest.mock import patch

        rel = "challenges/inbox/swarm-web"
        task_dir = os.path.join(self.root, *rel.split("/"))
        os.makedirs(os.path.join(task_dir, "files"), exist_ok=True)
        with open(os.path.join(task_dir, "题目.md"), "w", encoding="utf-8") as fh:
            fh.write("# Web challenge\n\n## 目标地址\nhttps://authorized.example.test\n")
        pipeline._register(self.root, rel, "swarm-web", "swarm-web")
        with pipeline.db() as con:
            row = dict(con.execute("SELECT * FROM queue WHERE rel=?", (rel,)).fetchone())

        for agent_name, model_name in (("ctf-web", "test-provider/web-model"),
                                      ("ctf-verifier", "test-provider/verify-model")):
            with open(os.path.join(self.root, ".opencode", "agents", agent_name + ".md"),
                      "w", encoding="utf-8") as fh:
                fh.write("---\nname: " + agent_name + "\nmodel: " + model_name + "\n---\n")

        seen_models = []
        def fake_run(_root, role_row, role_log, timeout=900, prompt_text=None, model_override=None):
            seen_models.append((role_row["agent"], model_override))
            prompt = prompt_text or ""
            if "[ROLE: VERIFIER]" in prompt:
                output = "VERDICT: VERIFIED\n独立复核通过。"
            elif "[ROLE: RECON]" in prompt:
                output = "RECON_REPORT\n目标是题目明确给出的授权 Web 靶场。"
            else:
                output = "FLAG: flag{swarm_pipeline_test}"
            os.makedirs(os.path.dirname(role_log), exist_ok=True)
            with open(role_log, "w", encoding="utf-8") as fh:
                fh.write(prompt + "\n---\n" + output)
            return 0, 0.01

        log_path = os.path.join(self.root, "logs", "pipe", "swarm-web.log")
        with patch.object(pipeline, "_run_opencode", side_effect=fake_run):
            result, candidate, transcript, board = pipeline._run_dactf_swarm(
                self.root, row, log_path)

        self.assertTrue(result.verified)
        self.assertEqual(candidate, "flag{swarm_pipeline_test}")
        self.assertIn("VERDICT: VERIFIED", transcript)
        self.assertIn(("ctf-web", "test-provider/web-model"), seen_models)
        self.assertIn(("ctf-verifier", "test-provider/verify-model"), seen_models)
        agents = board.agents_for_task(rel)
        self.assertTrue(any(a["role"].startswith("recon/") for a in agents))
        self.assertTrue(any(a["role"].startswith("solver/") for a in agents))
        self.assertTrue(any(a["role"].startswith("verifier/") for a in agents))


    def test_nonzero_opencode_exit_marks_agent_failed(self):
        from unittest.mock import patch
        rel = "challenges/inbox/model-error"
        task_dir = os.path.join(self.root, *rel.split("/"))
        os.makedirs(os.path.join(task_dir, "files"), exist_ok=True)
        with open(os.path.join(task_dir, "题目.md"), "w", encoding="utf-8") as fh:
            fh.write("# Web challenge\\n\\n目标地址：https://authorized.example.test\\n")
        pipeline._register(self.root, rel, "model-error", "model-error")
        with pipeline.db() as con:
            row = dict(con.execute("SELECT * FROM queue WHERE rel=?", (rel,)).fetchone())

        def failed_process(_root, role_row, role_log, timeout=900, prompt_text=None, model_override=None):
            os.makedirs(os.path.dirname(role_log), exist_ok=True)
            with open(role_log, "w", encoding="utf-8") as fh:
                fh.write((prompt_text or "") + "\\n---\\nAPI Error: 429 rate limit")
            return 1, 0.01

        with patch.object(pipeline, "_run_opencode", side_effect=failed_process):
            _result, _candidate, _transcript, board = pipeline._run_dactf_swarm(
                self.root, row, os.path.join(self.root, "logs", "model-error.log"))
        agents = board.agents_for_task(rel)
        self.assertTrue(agents)
        self.assertTrue(all(agent["status"] == "failed" for agent in agents))
        self.assertTrue(any("exit code 1" in agent["last_error"] for agent in agents))

    def test_failed_swarm_attempt_requeues_both_pipeline_and_blackboard(self):
        from types import SimpleNamespace
        from unittest.mock import patch

        rel = "challenges/inbox/retry-web"
        task_dir = os.path.join(self.root, *rel.split("/"))
        os.makedirs(os.path.join(task_dir, "files"), exist_ok=True)
        with open(os.path.join(task_dir, "题目.md"), "w", encoding="utf-8") as fh:
            fh.write("# Web challenge\n\n## 目标地址\nhttps://authorized.example.test\n")
        pipeline._register(self.root, rel, "retry-web", "retry-web")
        with pipeline.db() as con:
            con.execute("UPDATE queue SET status='running',attempts=1 WHERE rel=?", (rel,))
            row = dict(con.execute("SELECT * FROM queue WHERE rel=?", (rel,)).fetchone())
        board = pipeline._swarm_blackboard(self.root)
        owner = "pipeline-%s" % os.getpid()
        self.assertIsNotNone(board.claim_task(owner, lease_seconds=120, scope=rel))
        fake_result = SimpleNamespace(verified=False, roles_run=("recon",),
                                      routed_agents=("ctf-web",))
        with patch.object(pipeline, "_run_dactf_swarm",
                          return_value=(fake_result, None, "No verified flag", board)):
            pipeline.run_one(self.root, row)
        with pipeline.db() as con:
            state = con.execute("SELECT status,attempts FROM queue WHERE rel=?", (rel,)).fetchone()
        self.assertEqual(state["status"], "queued")
        self.assertEqual(state["attempts"], 1)
        self.assertEqual(board.task_status(rel)["status"], "queued")


    def test_rename_running_challenge_keeps_task_identity_and_state(self):
        with pipeline.db() as con:
            con.execute("UPDATE queue SET status='running',session='active-session' WHERE id=1")
        result = pipeline.rename_row(self.root, 1, "Web 靶场 - 已补题名")
        self.assertTrue(result["ok"])
        self.assertTrue(result["running"])
        self.assertEqual(result["previous_name"], "test")
        with pipeline.db() as con:
            row = con.execute("SELECT id,name,rel,status,session FROM queue WHERE id=1").fetchone()
        self.assertEqual(row["name"], "Web 靶场 - 已补题名")
        self.assertEqual(row["rel"], "test/1")
        self.assertEqual(row["status"], "running")
        self.assertEqual(row["session"], "active-session")

    def test_rename_rejects_duplicate_or_unsafe_name(self):
        with pipeline.db() as con:
            con.execute("INSERT INTO queue(name,rel,agent,status,created) VALUES(?,?,?,?,?)",
                        ("another", "test/2", "ctf-web", "queued", pipeline.now()))
        self.assertFalse(pipeline.rename_row(self.root, 1, "another")["ok"])
        self.assertFalse(pipeline.rename_row(self.root, 1, "../escape")["ok"])


    def test_crypto_attachment_filename_beats_generic_zip_magic(self):
        rel = "challenges/inbox/题目1"
        task_dir = os.path.join(self.root, *rel.split("/"))
        files_dir = os.path.join(task_dir, "files")
        os.makedirs(files_dir, exist_ok=True)
        with open(os.path.join(task_dir, "题目.md"), "w", encoding="utf-8") as fh:
            fh.write("# 题目1\n\n投递的题目。附件：crypto_challenge.zip\n")
        with open(os.path.join(files_dir, "crypto_challenge.zip"), "wb") as fh:
            fh.write(b"PK\x03\x04dummy")
        agent = pipeline._register(self.root, rel, "题目1", "crypto_challenge.zip")
        self.assertEqual(agent, "ctf-crypto")
        with pipeline.db() as con:
            row = con.execute("SELECT agent,note FROM queue WHERE rel=?", (rel,)).fetchone()
        self.assertEqual(row["agent"], "ctf-crypto")
        self.assertNotIn("magic改判", row["note"])

    def test_attachment_readme_content_routes_crypto(self):
        rel = "challenges/inbox/opaque-upload"
        task_dir = os.path.join(self.root, *rel.split("/"))
        files_dir = os.path.join(task_dir, "files")
        os.makedirs(files_dir, exist_ok=True)
        with open(os.path.join(task_dir, "题目.md"), "w", encoding="utf-8") as fh:
            fh.write("# 题目1\n\n附件见压缩包。\n")
        with open(os.path.join(files_dir, "README.txt"), "w", encoding="utf-8") as fh:
            fh.write("Given RSA modulus n and ciphertext c. Recover the plaintext using the private exponent.")
        with open(os.path.join(files_dir, "payload.zip"), "wb") as fh:
            fh.write(b"PK\x03\x04dummy")
        agent, why, _names, _statement = pipeline._classify_challenge(self.root, rel, "题目1")
        self.assertEqual(agent, "ctf-crypto")
        self.assertIn("kw=", why)

    def test_nested_folder_archive_content_routes_challenge(self):
        import zipfile
        rel = "challenges/inbox/folder-archive"
        task_dir = os.path.join(self.root, *rel.split("/"))
        files_dir = os.path.join(task_dir, "files")
        os.makedirs(files_dir, exist_ok=True)
        with open(os.path.join(task_dir, "题目.md"), "w", encoding="utf-8") as fh:
            fh.write("# 题目1\n附件在 files 目录。\n")
        archive = os.path.join(files_dir, "challenge.zip")
        with zipfile.ZipFile(archive, "w") as zf:
            zf.writestr("README.txt", "RSA modulus n and ciphertext c; recover plaintext with private key.")
        self.assertEqual(pipeline._extract_nested_archives(task_dir), 1)
        agent, _why, names, _statement = pipeline._classify_challenge(self.root, rel, "题目1")
        self.assertEqual(agent, "ctf-crypto")
        self.assertTrue(any(name.endswith("README.txt") for name in names), names)

    def test_binary_attachment_strings_are_used_for_routing(self):
        rel = "challenges/inbox/binary-crypto"
        task_dir = os.path.join(self.root, *rel.split("/"))
        files_dir = os.path.join(task_dir, "files")
        os.makedirs(files_dir, exist_ok=True)
        with open(os.path.join(task_dir, "题目.md"), "w", encoding="utf-8") as fh:
            fh.write("# challenge\n附件见文件。")
        with open(os.path.join(files_dir, "payload.bin"), "wb") as fh:
            fh.write(b"\x00\x01\x02" + b"RSA modulus ciphertext private exponent" + b"\x00" * 50000)
        agent, _why, _names, _statement = pipeline._classify_challenge(self.root, rel, "challenge")
        self.assertEqual(agent, "ctf-crypto")

    def test_attachment_extension_routes_without_text_clues(self):
        self.assertEqual(pipeline.classify("challenge capture.pcap")[0], "ctf-misc")
        self.assertEqual(pipeline.classify("challenge source.php")[0], "ctf-web")
        self.assertEqual(pipeline.classify("challenge mobile.apk")[0], "ctf-reverse")
        self.assertEqual(pipeline.classify("challenge archive.jar")[0], "ctf-reverse")

    def test_crypto_key_extensions_and_attachment_urls_do_not_force_web(self):
        self.assertEqual(pipeline.classify("challenge private.pem")[0], "ctf-crypto")
        self.assertEqual(pipeline.classify("challenge secret.enc")[0], "ctf-crypto")
        rel = "challenges/inbox/readme-link"
        task_dir = os.path.join(self.root, *rel.split("/"))
        os.makedirs(os.path.join(task_dir, "files"), exist_ok=True)
        with open(os.path.join(task_dir, "题目.md"), "w", encoding="utf-8") as fh:
            fh.write("# challenge\\n")
        with open(os.path.join(task_dir, "files", "README.txt"), "w", encoding="utf-8") as fh:
            fh.write("Reference docs: https://example.com/help")
        self.assertNotEqual(pipeline._classify_challenge(self.root, rel, "challenge")[0], "ctf-web")

    def test_explicit_target_url_in_statement_still_routes_web(self):
        rel = "challenges/inbox/explicit-web"
        task_dir = os.path.join(self.root, *rel.split("/"))
        os.makedirs(task_dir, exist_ok=True)
        with open(os.path.join(task_dir, "题目.md"), "w", encoding="utf-8") as fh:
            fh.write("目标地址：https://authorized-lab.example/challenge")
        agent, why, _names, _statement = pipeline._classify_challenge(self.root, rel, "challenge")
        self.assertEqual(agent, "ctf-web")
        self.assertEqual(why, "explicit-target-url")

    def test_extension_is_taken_from_actual_nested_attachment_filename(self):
        rel = "challenges/inbox/extension-only"
        task_dir = os.path.join(self.root, *rel.split("/"))
        files_dir = os.path.join(task_dir, "files")
        os.makedirs(files_dir, exist_ok=True)
        with open(os.path.join(task_dir, "题目.md"), "w", encoding="utf-8") as fh:
            fh.write("# challenge\\n")
        with open(os.path.join(files_dir, "endpoint.php"), "wb") as fh:
            fh.write(b"\\x00\\x01binary-no-keywords")
        agent, why, names, _statement = pipeline._classify_challenge(self.root, rel, "challenge")
        self.assertEqual(agent, "ctf-web")
        self.assertIn("endpoint.php", " ".join(names))
        self.assertIn("filetype=.php", why)

    def test_generic_image_magic_does_not_override_semantic_route(self):
        rel = "challenges/inbox/image-crypto"
        task_dir = os.path.join(self.root, *rel.split("/"))
        files_dir = os.path.join(task_dir, "files")
        os.makedirs(files_dir, exist_ok=True)
        with open(os.path.join(task_dir, "题目.md"), "w", encoding="utf-8") as fh:
            fh.write("# challenge\nRSA ciphertext and modulus are provided.\n")
        with open(os.path.join(files_dir, "cipher.png"), "wb") as fh:
            fh.write(b"\x89PNG\r\n\x1a\ndummy")
        agent, _why, _names, _statement = pipeline._classify_challenge(self.root, rel, "challenge")
        self.assertEqual(agent, "ctf-crypto")

    def test_retry_reclassification_updates_persisted_category(self):
        rel = "challenges/inbox/reclassify-on-retry"
        task_dir = os.path.join(self.root, *rel.split("/"))
        os.makedirs(os.path.join(task_dir, "files"), exist_ok=True)
        with open(os.path.join(task_dir, "题目.md"), "w", encoding="utf-8") as fh:
            fh.write("# challenge\n")
        with open(os.path.join(task_dir, "files", "hint.txt"), "w", encoding="utf-8") as fh:
            fh.write("RSA ciphertext private key modulus")
        pipeline._register(self.root, rel, "challenge", "challenge")
        with pipeline.db() as con:
            row = con.execute("SELECT agent FROM queue WHERE rel=?", (rel,)).fetchone()
        self.assertEqual(row["agent"], "ctf-crypto")
        board = pipeline._swarm_blackboard(self.root)
        self.assertEqual(board.task_status(rel)["status"], "queued")

    def test_crypto_statement_beats_image_attachment_magic(self):
        rel = "challenges/inbox/题目2"
        task_dir = os.path.join(self.root, *rel.split("/"))
        files_dir = os.path.join(task_dir, "files")
        os.makedirs(files_dir, exist_ok=True)
        with open(os.path.join(task_dir, "题目.md"), "w", encoding="utf-8") as fh:
            fh.write("# 题目2\n\n给定 RSA 密文，求解明文。\n")
        with open(os.path.join(files_dir, "cipher.png"), "wb") as fh:
            fh.write(b"\x89PNG\r\n\x1a\ndummy")
        agent = pipeline._register(self.root, rel, "题目2", "题目2")
        self.assertEqual(agent, "ctf-crypto")


if __name__ == "__main__":
    unittest.main()
