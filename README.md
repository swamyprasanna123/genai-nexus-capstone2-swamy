# Veldra Incident Response Agent

An AI-powered incident response agent built using Python, Google Gemini, and the Model Context Protocol (MCP).

## Features

- Investigates incidents using alerts, metrics, logs, deployments, and service health.
- Uses MCP tools to interact with the Veldra operations backend.
- Follows production change, incident severity, and change-freeze policies.
- Requires authorization and approval for production changes.
- Supports incident creation, updates, notes, and paging.
- Maintains conversation context and records tool execution traces.

## Project Structure

```text
agent/       AI agent and tool-calling workflow
server/      MCP server and tools
data/        Backend, policies, runbooks, and sample tasks
eval/        Evaluation test set and scoring scripts
chat.py      Interactive chat interface
run_tasks.py Task execution runner