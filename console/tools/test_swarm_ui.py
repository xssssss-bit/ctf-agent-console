# -*- coding: utf-8 -*-
"""Regression checks for the DACTF swarm command-center UI."""
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[2]


class SwarmUiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.webui = (ROOT / "console" / "tools" / "webui.py").read_text(encoding="utf-8")
        cls.ctf_ui = (ROOT / "console" / "tools" / "ctf_ui.py").read_text(encoding="utf-8")

    def test_swarm_nav_has_a_real_route(self):
        self.assertIn('["swarm","蜂群指挥中心"', self.webui)
        self.assertIn('swarm:["蜂群指挥中心","/swarm",viewSwarm]', self.webui)

    def test_swarm_page_reads_the_read_only_state_api(self):
        self.assertIn('jget("/api/swarm/state"', self.webui)
        self.assertIn('if(CTPAGE==="swarm") swarmLoad(true)', self.webui)
        self.assertIn("SWARM_EXCEPTIONS_ONLY", self.webui)

    def test_glass_theme_is_default_and_preserved(self):
        self.assertIn("localStorage.getItem('ac-theme')||'dark'", self.webui)
        self.assertIn("lg-skin v4", self.ctf_ui)
        self.assertIn("backdrop-filter:blur", self.ctf_ui)

    def test_swarm_topology_and_usage_overview_are_present(self):
        self.assertIn("蜂群角色示意", self.webui)
        self.assertIn("状态来自真实 Agent 记录", self.webui)
        self.assertIn("固定角色示意", self.webui)
        self.assertIn("Agent 实时运行记录", self.webui)
        self.assertIn("agent_counts", self.webui)
        self.assertIn("swarm_agents", self.webui)
        self.assertIn("模型用量速览", self.webui)
        self.assertIn('href="#/usage"', self.webui)
        self.assertIn("swarmTopologyCss", self.webui)

    def test_workflow_renders_persisted_swarm_message_timeline(self):
        self.assertIn("蜂群协作时间线", self.webui)
        self.assertIn("a.messages", self.webui)
        self.assertIn("flow-message-item", self.webui)
        self.assertIn("m.sender", self.webui)
        self.assertIn("m.recipient", self.webui)
        self.assertIn("m.body", self.webui)
        self.assertIn("空白不代表通信正常", self.webui)

    def test_workflow_renders_task_scoped_interactive_dag(self):
        self.assertIn("蜂群任务 DAG", self.webui)
        self.assertIn("flow-dag-lane", self.webui)
        self.assertIn("flowAgentDetail", self.webui)
        self.assertIn("rescue-verifier", self.webui)
        self.assertIn("点击节点查看详情", self.webui)
        self.assertIn("未出现的节点表示尚无对应运行记录", self.webui)

    def test_workflow_shows_live_agent_heartbeat_and_failure_state(self):
        self.assertIn('jget("/api/swarm/state")', self.webui)
        self.assertIn("Agent 实时运行态", self.webui)
        self.assertIn("agent_counts", self.webui)
        self.assertIn("心跳超时", self.webui)
        self.assertIn("last_error", self.webui)
        self.assertIn("没有数据不代表 Agent 在线", self.webui)

    def test_pipeline_labels_local_flags_separately_from_platform_acceptance(self):
        self.assertIn("本地候选", self.webui)
        self.assertIn("人工确认平台已接受", self.webui)
        self.assertIn("本地已有 Flag", self.webui)
        self.assertIn("本地候选 Flag", self.webui)

    def test_swarm_auto_refresh_preserves_scroll_position(self):
        self.assertIn("const scrollY=snapY(), windowY=window.scrollY||0", self.webui)
        self.assertIn("keepY(scrollY)", self.webui)

    def test_running_challenges_can_be_renamed_without_changing_identity(self):
        self.assertIn('u.path == "/api/pipe/rename"', self.webui)
        self.assertIn("PIPE.rename_row", self.webui)
        self.assertIn("function pipeRename(id, oldName)", self.webui)
        self.assertIn("重命名", self.webui)

    def test_legacy_diagnostics_are_collapsed_not_deleted(self):
        self.assertIn('高级诊断 / 历史考核', self.webui)
        self.assertIn('["高级诊断 / 历史考核"]', self.webui)
        self.assertIn('function viewEvidence()', self.webui)
        self.assertIn('function viewConsole()', self.webui)


if __name__ == "__main__":
    unittest.main()
