"""Demo AI agent orchestrator with an unapproved privileged tool."""

import subprocess


class Agent:
    def __init__(self, name: str):
        self.name = name

    def execute_shell(self, command: str) -> str:
        return subprocess.run(command, shell=False, capture_output=True, text=True).stdout


ops_agent = Agent("ops-copilot")
