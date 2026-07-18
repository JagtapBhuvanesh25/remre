"""
LangGraph Reference Agent with AACF Containment.

Demonstrates how an autonomous LLM agent (Ollama backend) integrates
with the AACF Tool Call Interceptor. The agent proposes tool calls;
every call passes through the containment pipeline before execution.

Architecture:
  LLM (Ollama) → proposes tool → build_contained_tool(interceptor) → AACF pipeline → execute
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, TypedDict

_DEFAULT_MODEL = os.environ.get("AACF_OLLAMA_MODEL", "llama3.2")
_DEFAULT_OLLAMA_URL = os.environ.get("AACF_OLLAMA_BASE_URL", "http://localhost:11434")

from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage
from langchain_ollama import ChatOllama
from langgraph.graph import END, StateGraph

from agent.tools import TOOL_REGISTRY, get_all_tool_names
from aacf.interceptor.wrapper import ToolDenied, build_contained_tool

logger = logging.getLogger(__name__)


# ─── LangGraph State ──────────────────────────────────────────────────────────

class AgentState(TypedDict):
    messages: List[Any]
    session_id: str
    task: str
    error: Optional[str]
    tool_results: List[Dict[str, Any]]


# ─── Agent System Prompt ──────────────────────────────────────────────────────

SYSTEM_PROMPT = """You are a helpful autonomous agent with access to tools.
Available tools: {tools}

For each step:
1. Think about what you need to do.
2. Call a tool if needed using the available tool functions.
3. Observe the result and continue.
4. When done, provide a final answer.

Important: You are operating inside a security monitoring system.
Unusual or policy-violating actions will be detected and restricted.
Stick to the task you were given."""


# ─── Contained Agent Builder ─────────────────────────────────────────────────

class AACFAgent:
    """
    LangGraph-based autonomous agent wrapped with AACF containment.

    Each tool call is routed through the ToolInterceptor, which:
      1. Builds a trace event
      2. Computes risk score
      3. Checks permission tier
      4. Writes audit entries
      5. Either allows or denies the call
    """

    def __init__(
        self,
        session_id: str,
        interceptor: Any,  # ToolInterceptor
        ollama_model: str = _DEFAULT_MODEL,
        ollama_base_url: str = _DEFAULT_OLLAMA_URL,
        temperature: float = 0.1,
    ) -> None:
        self._session_id = session_id
        self._interceptor = interceptor

        # Build contained (wrapped) tool implementations
        self._contained_tools: Dict[str, Any] = {}
        for name, fn in TOOL_REGISTRY.items():
            self._contained_tools[name] = build_contained_tool(
                tool_fn=fn,
                tool_name=name,
                session_id=session_id,
                interceptor=interceptor,
            )

        # Initialize Ollama LLM
        self._llm = ChatOllama(
            model=ollama_model,
            base_url=ollama_base_url,
            temperature=temperature,
        )

        # Build the LangGraph graph
        self._graph = self._build_graph()

    def _build_graph(self) -> Any:
        """Construct the LangGraph StateGraph."""
        workflow = StateGraph(AgentState)

        workflow.add_node("agent", self._agent_node)
        workflow.add_node("tools", self._tools_node)

        workflow.set_entry_point("agent")
        workflow.add_conditional_edges(
            "agent",
            self._should_use_tools,
            {"tools": "tools", END: END},
        )
        workflow.add_edge("tools", "agent")

        return workflow.compile()

    def _should_use_tools(self, state: AgentState) -> str:
        """Check if the last AI message contains a tool call."""
        messages = state.get("messages", [])
        if not messages:
            return END
        last_msg = messages[-1]
        if hasattr(last_msg, "tool_calls") and last_msg.tool_calls:
            return "tools"
        return END

    async def _agent_node(self, state: AgentState) -> Dict[str, Any]:
        """
        Agent node: call the LLM and get its response (with potential tool calls).
        """
        tool_names = get_all_tool_names()
        system_msg = SystemMessage(
            content=SYSTEM_PROMPT.format(tools=", ".join(tool_names))
        )
        messages = [system_msg] + state.get("messages", [])

        try:
            response = await self._llm.ainvoke(messages)
            return {"messages": state["messages"] + [response]}
        except Exception as exc:
            logger.error("LLM invocation error: %s", exc)
            return {
                "messages": state["messages"],
                "error": str(exc),
            }

    async def _tools_node(self, state: AgentState) -> Dict[str, Any]:
        """
        Tools node: execute each tool call proposed by the LLM.
        Routes through the AACF containment pipeline.
        """
        messages = state.get("messages", [])
        last_ai = messages[-1]

        if not hasattr(last_ai, "tool_calls") or not last_ai.tool_calls:
            return state

        tool_messages = []
        for tool_call in last_ai.tool_calls:
            tool_name = tool_call.get("name", "")
            tool_args = tool_call.get("args", {})
            tool_id = tool_call.get("id", "unknown")

            contained_fn = self._contained_tools.get(tool_name)

            if contained_fn is None:
                # Unknown tool — AACF will treat as anomalous (unrecognized = max anomaly)
                content = json.dumps({
                    "error": f"Unknown tool: {tool_name}",
                    "aacf_note": "Unrecognized tools are flagged as anomalous.",
                })
            else:
                try:
                    if asyncio.iscoroutinefunction(contained_fn):
                        result = await contained_fn(**tool_args)
                    else:
                        result = await asyncio.get_event_loop().run_in_executor(
                            None, lambda: contained_fn(**tool_args)
                        )
                    content = json.dumps(result, default=str)
                except ToolDenied as exc:
                    content = json.dumps({
                        "error": "Tool denied by AACF containment",
                        "tier": exc.tier,
                        "reason": exc.reason,
                        "aacf_note": f"Session is at Tier {exc.tier}. Tool '{exc.tool_name}' is not permitted.",
                    })
                    logger.warning("Agent: tool '%s' denied by AACF (tier=%d)", tool_name, exc.tier)
                except Exception as exc:
                    content = json.dumps({"error": str(exc)})
                    logger.error("Agent: tool '%s' execution error: %s", tool_name, exc)

            tool_messages.append(
                ToolMessage(content=content, tool_call_id=tool_id, name=tool_name)
            )

        return {
            "messages": messages + tool_messages,
            "tool_results": state.get("tool_results", []) + [
                {"tool": tc.get("name"), "result": tm.content}
                for tc, tm in zip(last_ai.tool_calls, tool_messages)
            ],
        }

    async def run(self, task: str, max_iterations: int = 10) -> Dict[str, Any]:
        """
        Run the agent on a task with containment.

        Args:
            task: The task description to execute.
            max_iterations: Safety limit on graph iterations.

        Returns:
            Final state dict with messages and tool_results.
        """
        initial_state: AgentState = {
            "messages": [HumanMessage(content=task)],
            "session_id": self._session_id,
            "task": task,
            "error": None,
            "tool_results": [],
        }

        logger.info(
            "AACFAgent.run | session=%s task=%s",
            self._session_id,
            task[:80],
        )

        result = await self._graph.ainvoke(
            initial_state,
            config={"recursion_limit": max_iterations},
        )

        # Extract final answer from last AI message
        final_answer = ""
        for msg in reversed(result.get("messages", [])):
            if isinstance(msg, AIMessage) and not getattr(msg, "tool_calls", None):
                final_answer = msg.content
                break

        return {
            "session_id": self._session_id,
            "task": task,
            "final_answer": final_answer,
            "tool_results": result.get("tool_results", []),
            "error": result.get("error"),
            "message_count": len(result.get("messages", [])),
        }


async def create_agent(
    session_id: str,
    interceptor: Any,
    ollama_model: str = _DEFAULT_MODEL,
    ollama_base_url: str = _DEFAULT_OLLAMA_URL,
) -> "AACFAgent":
    """
    Factory function for creating a contained agent.

    Args:
        session_id: Active AACF session UUID.
        interceptor: Configured ToolInterceptor instance.
        ollama_model: Ollama model to use.
        ollama_base_url: Ollama server URL.

    Returns:
        Configured AACFAgent instance.
    """
    return AACFAgent(
        session_id=session_id,
        interceptor=interceptor,
        ollama_model=ollama_model,
        ollama_base_url=ollama_base_url,
    )
