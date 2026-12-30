"""Fraud agent: detect common warning signs and retain the matched excerpts."""

from dataclasses import dataclass
import re

from .models import Finding, Source


@dataclass(frozen=True)
class Rule:
    code: str
    title: str
    points: int
    explanation: str
    pattern: re.Pattern[str]


def rule(code: str, title: str, points: int, explanation: str, pattern: str) -> Rule:
    return Rule(code, title, points, explanation, re.compile(pattern, re.I))


RULES = (
    rule("payment", "Upfront payment requested", 40,
         "A payment tied to getting a job is a strong warning sign.",
         r"\b(?:pay|send|submit|deposit)\b[^.?!;\n]{0,32}"
         r"(?:\b(?:refundable|application|training|processing|onboarding|equipment|registration|background check)\b"
         r"[^.?!;\n]{0,18}\b(?:fee|deposit)\b|\bupfront\b|\bin advance\b)"
         r"|\b(?:fee|deposit) (?:is required|must be paid) (?:before|to start)\b"),
    rule("check", "Check and transfer instructions", 55,
         "A check followed by instructions to send money or buy equipment resembles a fake-check scheme.",
         r"\b(?:check|cheque)\b[^.?!;\n]{0,100}\b(?:send|return|transfer|wire)\b[^.?!;\n]{0,32}"
         r"\b(?:money|funds|balance|remainder|difference|vendor)\b"
         r"|\b(?:deposit|cash)\b[^.?!;\n]{0,28}\b(?:check|cheque)\b"
         r"[^.?!;\n]{0,65}\b(?:buy|purchase)\b[^.?!;\n]{0,24}\bequipment\b"),
    rule("payment_method", "Gift-card or crypto payment requested", 30,
         "Gift cards and cryptocurrency can be difficult to recover after a transfer.",
         r"\b(?:pay|send|purchase|buy|transfer)\b[^.?!;\n]{0,34}"
         r"\b(?:gift cards?|bitcoin|crypto(?:currency)?)\b"),
    rule("sensitive_data", "Sensitive information requested", 30,
         "Confirm the employer and the onboarding process before sharing financial or identity information.",
         r"\b(?:send|provide|submit|upload|reply with|share)\b[^.?!;\n]{0,32}"
         r"\b(?:social security number|ssn|bank (?:account|details)|routing number|passport|government(?:-issued)? id)\b"),
    rule("no_interview", "Hiring without an interview", 20,
         "An offer that explicitly skips the interview is worth checking with the employer.",
         r"\b(?:no interviews? (?:(?:is|are) )?(?:needed|required|necessary)|without (?:an? )?interview|skip (?:the )?interview)\b"),
    rule("urgency", "Short deadline or pressure", 10,
         "A short deadline can limit the time available to check who sent the offer.",
         r"\b(?:reply|respond|accept|act|pay)\b[^.?!;\n]{0,22}"
         r"\b(?:immediately|within (?:[1-9]|1[0-2]) hours?|within (?:one|two) hours?|right away)\b"
         r"|\b(?:this )?offer expires (?:today|tonight)\b"),
    rule("messaging", "Recruiting moved to a messaging app", 10,
         "Independently confirm the contact before continuing the hiring process in a messaging app.",
         r"\b(?:contact|message|chat|interview|reach)\b[^.?!;\n]{0,35}\b(?:telegram|whatsapp|signal)\b"),
    rule("shipping", "Package reshipping duties", 40,
         "Receiving and forwarding packages from home is a known job-scam pattern.",
         r"\b(?:receive|accept)\b[^.?!;\n]{0,30}\bpackages\b[^.?!;\n]{0,45}"
         r"\b(?:forward|reship|re-ship)\b"),
)

DENIAL = re.compile(
    r"\b(?:never|do not|don['’]t|won['’]t|will not|not required to|no need to|"
    r"should not|shouldn['’]t|must not|you don['’]t have to)\s+"
    r"(?:(?:ever|be asked to|ask you to)\s+)?$", re.I,
)


def analyze_fraud(offer: str) -> tuple[Finding, ...]:
    findings = []
    for signal in RULES:
        for match in signal.pattern.finditer(offer):
            if DENIAL.search(offer[max(0, match.start() - 64):match.start()]):
                continue
            findings.append(Finding(
                signal.code, signal.title, signal.points, signal.explanation,
                match.group(), Source.OFFER,
            ))
            break
    return tuple(findings)
