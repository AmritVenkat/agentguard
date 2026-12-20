"""Entrypoint: uvicorn main:app --port 8000"""
from agentguard.api import create_app

app = create_app()
