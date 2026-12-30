"""Verdict agent: score evidence and select a grounded next step."""

from collections.abc import Callable
import json

import httpx

from .models import Finding

ACTIONS = {
    "payment": "Pause before paying. Confirm the job through the employer's published careers page or phone number.",
    "check": "Pause before depositing the check or sending money. If you've already deposited it, contact your bank.",
    "payment_method": "Pause before buying gift cards or transferring cryptocurrency. Confirm the job through the employer directly.",
    "sensitive_data": "Hold off on sharing identity or bank details until you've confirmed the employer and its official onboarding process.",
    "no_interview": "Ask the employer through an independently sourced contact to confirm the offer and interview process.",
    "urgency": "Take time to verify the offer through the employer's official careers channel before responding.",
    "messaging": "Confirm the recruiter's contact details through the employer before moving the conversation to a messaging app.",
    "shipping": "Pause before accepting or forwarding packages. Ask the employer directly to confirm the duties.",
    "personal_email": "Use the employer's published careers contact to confirm the recruiter's connection to the role.",
    "domain_mismatch": "Ask the employer through the known domain whether this address or staffing partner handles the role.",
    "mail_routing": "Find an official contact independently and confirm the recruiter's email address before replying.",
    "verify_employer": "Find the posting on the employer's official careers page and verify the recruiter through a published contact.",
}
DEFAULT_MODEL = "openai/gpt-oss-20b"
GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"


def groq_json(system: str, content: str, key: str, model: str, *, max_tokens: int) -> object:
    response = httpx.post(
        GROQ_URL,
        headers={"Authorization": f"Bearer {key}"},
        json={
            "model": model,
            "temperature": 0,
            "max_completion_tokens": max_tokens,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": content},
            ],
        },
        timeout=8,
    )
    response.raise_for_status()
    return json.loads(response.json()["choices"][0]["message"]["content"])


def choose_with_groq(
    candidates: dict[str, str], key: str, model: str = DEFAULT_MODEL,
) -> str:
    response = groq_json(
        "Select the best immediate next step for someone checking a job offer. "
        "Candidates and their observed signal weights are provided in priority order. "
        'Return only a JSON object {"action_id": "<one supplied ID>"}.',
        json.dumps(candidates), key, model, max_tokens=256,
    )
    return response["action_id"]


def generate_verdict(
    findings: tuple[Finding, ...],
    offer_length: int,
    choose_action: Callable[[dict[str, str]], str] | None = None,
) -> tuple[int, str, str, str]:
    score = min(100, sum(finding.points for finding in findings))
    if score >= 55:
        level = "High risk"
    elif score >= 25:
        level = "Elevated risk"
    elif offer_length < 80:
        level = "Limited evidence"
    else:
        level = "Low observed risk"

    ranked = sorted(findings, key=lambda finding: -finding.points)
    candidates = {
        finding.code: f"{finding.points} points | {ACTIONS[finding.code]}" for finding in ranked
    } or {"verify_employer": ACTIONS["verify_employer"]}
    selection = next(iter(candidates))
    status = "Local guidance"
    if choose_action and len(candidates) > 1:
        try:
            groq_choice = choose_action(candidates)
            if not isinstance(groq_choice, str) or groq_choice not in candidates:
                raise ValueError("Invalid action ID")
            selection = groq_choice
            status = "Groq-assisted guidance"
        except (httpx.HTTPError, ValueError, TypeError, KeyError, IndexError):
            status = "Local guidance · Groq unavailable"
    elif choose_action:
        status = "Local guidance · one applicable action"
    return score, level, ACTIONS[selection], status
