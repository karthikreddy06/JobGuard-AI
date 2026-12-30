"""Streamlit dashboard for JobGuard AI."""

import os
from pathlib import Path

import streamlit as st

from jobguard.analysis import MAX_OFFER_LENGTH
from jobguard.investigation import Activity, Investigation, Status, investigate
from jobguard.samples import SAMPLES
from jobguard.verdict import DEFAULT_MODEL

st.set_page_config(page_title="JobGuard AI", page_icon="🛡️", layout="wide")
st.html(Path(__file__).with_name("dashboard.css"))


def setting(name: str, default: str = "") -> str:
    value = os.environ.get(name)
    if value is None:
        try:
            value = st.secrets.get(name, default)
        except FileNotFoundError:
            value = default
    return str(value).strip()


def load_sample() -> None:
    label = st.session_state.sample
    if label:
        st.session_state.offer = SAMPLES[label]
        st.session_state.trusted_domain = ""
        st.session_state.report = None
        st.session_state.error = None


def activity_line(event: Activity) -> None:
    st.text(f"{event.time}  {event.message}")


def display_report(report: Investigation) -> None:
    style = {"High concern": "high", "Review before proceeding": "elevated"}.get(report.verdict, "")
    st.html(f'<div class="score-card {style}"><div class="score-label">{report.verdict}</div></div>')
    st.write(report.summary)
    st.markdown("**Recommended next step**")
    st.write(report.screening.action)
    st.caption(f"Supporting screening signals: {report.screening.score}/100. The score is a heuristic.")

    labels = [f"{status.value} ({sum(item.status == status for item in report.evidence)})" for status in Status]
    *categories, extracted = st.tabs([*labels, "Offer claims"])
    for status, tab in zip(Status, categories, strict=True):
        with tab:
            entries = [item for item in report.evidence if item.status == status]
            if not entries:
                st.caption("No findings in this category.")
            for item in entries:
                with st.expander(item.title):
                    st.text(item.detail)
                    if item.url:
                        st.link_button(item.source, item.url)
                    elif item.source:
                        st.caption(item.source)
    with extracted:
        st.caption(report.offer.mode)
        for label, value in (
            ("Claimed employer", report.offer.company),
            ("Claimed role", report.offer.role),
            ("Recruiter email candidate", report.offer.recruiter_email),
        ):
            st.markdown(f"**{label}**")
            st.text(value or "Unavailable")
        if report.offer.claims:
            st.markdown("**Quoted claims**")
            for claim in report.offer.claims:
                st.text(claim)
    st.download_button(
        "Download investigation report",
        data=report.to_text(),
        file_name=f"jobguard-investigation-{report.started:%Y%m%d-%H%M%S}.txt",
        mime="text/plain",
        on_click="ignore",
    )


groq_key = setting("GROQ_API_KEY")
st.html(
    '<div class="brand"><span class="brand-icon" aria-hidden="true">✓</span>JobGuard AI</div>'
    '<div class="hero"><h1>Recruitment investigation</h1>'
    '<p>Trace a job offer to its public sources. Review company records, mail domains, '
    'and employer-linked job postings before you respond.</p></div>'
)

with st.container(key="workspace"):
    input_col, output_col = st.columns([1, 1.15], gap="medium")
    with input_col:
        st.subheader("Offer details")
        st.selectbox(
            "Try a sample offer",
            options=("", *SAMPLES),
            format_func=lambda label: label or "Choose a sample",
            key="sample",
            on_change=load_sample,
        )
        with st.form("offer_form", border=True):
            offer = st.text_area(
                "Job offer text",
                height=220,
                max_chars=MAX_OFFER_LENGTH,
                key="offer",
                placeholder="Paste the offer or recruiter message. Remove personal information you don't need to investigate.",
            )
            trusted = st.text_input(
                "Trusted employer domain (optional)",
                key="trusted_domain",
                placeholder="company.example",
                max_chars=254,
                help="Enter a domain you've independently confirmed belongs to the employer.",
            )
            live = st.checkbox(
                "Investigate public sources", value=True,
                help="Queries public company data with the extracted employer name, and DNS and RDAP with contact domains.",
            )
            use_groq = st.checkbox(
                "Use Groq for extraction and tool planning",
                disabled=not groq_key,
                help="Sends the pasted offer, including any text you leave in it, to Groq.",
            )
            if not groq_key:
                st.caption("Groq is unavailable. Local extraction works best with Company, Role, and Recruiter email labels.")
            submitted = st.form_submit_button("Investigate offer", type="primary", width="stretch")
        error_slot = st.empty()

    with output_col:
        st.subheader("Investigation findings")
        activity_slot = st.empty()
        result_slot = st.container(key="results", border=True)

    if submitted:
        st.session_state.report = None
        st.session_state.error = None
        with activity_slot.container():
            activity = st.status("Investigation in progress", expanded=True)
        try:
            with activity:
                st.session_state.report = investigate(
                    offer, trusted_domain=trusted, live=live,
                    groq_key=groq_key if use_groq else "",
                    groq_model=setting("GROQ_MODEL", DEFAULT_MODEL),
                    on_activity=activity_line,
                )
                activity.update(label="Investigation complete", state="complete", expanded=False)
        except ValueError as exc:
            activity.update(label="Investigation could not start", state="error", expanded=False)
            st.session_state.error = str(exc)
    elif stored := st.session_state.get("report"):
        with activity_slot.container(), st.expander("Investigation activity (UTC)"):
            for event in stored.activities:
                activity_line(event)
    else:
        activity_slot.caption("Investigation activity appears here as each tool runs.")

    if st.session_state.get("error"):
        error_slot.error(st.session_state.error)
    with result_slot:
        report = st.session_state.get("report")
        if report:
            display_report(report)
        else:
            st.html('<div class="score-card"><div class="score-label">Awaiting an offer</div></div>')
            st.write("Start an investigation to see observed facts, warning signs, and claims that still need confirmation.")

    with st.expander("What the verdict covers"):
        st.write(
            "Verified findings describe specific facts returned by a named source. "
            "Suspicious findings flag inconsistencies or risk signals. "
            "Unverified findings show missing information, unavailable sources, or claims that require direct confirmation."
        )
        st.markdown("[FTC advice on job scams](https://consumer.ftc.gov/articles/job-scams)")
