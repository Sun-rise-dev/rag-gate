"""
rag-gate 模块主入口 — 支持通过 `python -m rag_gate` 启动 Typer CLI，
避免 Windows 应用控制策略限制独立 .exe 包装器时无法调用命令行工具
"""

from __future__ import annotations

from rag_gate.cli import app

# 仅在以模块方式直接运行时执行 Typer 应用分发
if __name__ == "__main__":
    app()
