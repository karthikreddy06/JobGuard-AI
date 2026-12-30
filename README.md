# JobGuard AI

JobGuard AI investigates pasted job offers and recruiter messages. The Streamlit dashboard tracks the investigation as it runs and groups findings into **Verified**, **Suspicious**, and **Unverified**. Download the report to retain the finding details, source URLs, and activity timeline. A verified entry confirms only the fact described by the source. Company records and public job postings cannot authenticate a recruiter or an offer.

## Run locally

Use Python 3.12. From the project directory on macOS or Linux, run:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m streamlit run app.py
```

On Windows, use `py -3.12 -m venv .venv` and run the install and launch commands with `.venv\Scripts\python.exe` in place of `python`.

Paste an offer or choose a sample. Leave **Investigate public sources** enabled to query live evidence. An independently confirmed employer domain is optional and can help when a company is missing from Wikidata. The app marks websites taken from this field as user supplied. Local extraction works best with separate `Company:`, `Role:`, and `Recruiter email:` labels. Disable public lookups and Groq to run offline after installation.

The genuine sample is a snapshot of the public Cloudflare **Analyst Relations Director** posting observed on December 30, 2026. The synthetic impersonation sample claims the same role while asking for money and identity documents. A real listing can be used in a fake message. If the listing moves or closes, a new investigation reports only the sources it can corroborate at that time. [Employer careers page](https://www.cloudflare.com/careers/) · [Observed public posting](https://boards.greenhouse.io/cloudflare/jobs/8495039?gh_jid=8495039)

## Investigation tools

| Tool | Evidence and limits |
| --- | --- |
| Extraction and planning | Optional Groq extracts verbatim employer, title, recruiter address, and claims and prioritizes eligible tools. The app checks the values against the submitted text and limits execution to fixed tool IDs. Local extraction and planning handle missing keys, invalid responses, and API limits. |
| Mail DNS | Checks MX and fallback A/AAAA through the configured resolver for up to four offer email domains. A DNS record establishes mail configuration only. |
| Registration | Uses the bundled Public Suffix List to identify up to two public registrable contact domains and IANA to find the authoritative HTTPS RDAP service. Registry records and dates are reported when present. Registrations under 90 days old are flagged for review. [IANA RDAP bootstrap](https://data.iana.org/rdap/dns.json) |
| Public company research | Searches Wikidata by extracted employer name, reports the matching directory entry when it can resolve the match, and uses its official-website statement to seed careers discovery. Wikidata is community maintained and has limited coverage. [Wikidata search API](https://www.mediawiki.org/wiki/Wikidata/API) |
| Careers investigation | Makes bounded HTTPS requests to the referenced employer site, honors its robots policy, and checks structured JobPosting data or a Greenhouse board linked from that site. It matches job titles and cites the observed posting. Unsupported job boards, private listings, JavaScript-only pages, and blocked sources may be inconclusive. [Greenhouse public Job Board API](https://docs.greenhouse.io/job-board.html) |
| Verdict | Uses external observations and the existing local offer signals. An external match never cancels warning signs. The local score is a heuristic. Offer authenticity and recruiter identity require confirmation through independently sourced employer contact information. [FTC job scam guidance](https://consumer.ftc.gov/articles/job-scams) |

The app does not open URLs pasted in an offer. The web transport restricts requests to public HTTPS addresses and validates DNS destinations before connecting. Careers discovery is limited to the employer site and a supported, employer-linked public board.

## Optional Groq Free plan setup

Create a key in a Groq **Free** plan account. Set `GROQ_API_KEY` in the server environment or in the ignored local file `.streamlit/secrets.toml`. Never commit the key. [Groq rate limits](https://console.groq.com/docs/rate-limits)

```toml
GROQ_API_KEY = "replace-with-your-free-plan-key"
# GROQ_MODEL = "openai/gpt-oss-20b"
```

The Groq checkbox sends the pasted offer to Groq for one structured extraction and planning request. Remove unnecessary personal information before enabling it. Live source searches send the extracted company name to Wikidata and contact domains to the configured DNS resolver and RDAP services. The Streamlit server holds the offer and report in the active session without a database.

## Test

```bash
python -m unittest discover -s tests -v
```

The tests cover offer screening, model output validation and fallback, DNS states, provider boundaries, employer-linked listings, report evidence, and the Streamlit form. Automated tests do not require an API key or live providers.

## Deploy on Streamlit Community Cloud

1. Push this project directory's contents to a GitHub repository. Keep `app.py`, `requirements.txt`, and `.streamlit/config.toml` at its root.
2. In Streamlit Community Cloud, select the repository, branch, and `app.py` as the main file. Choose Python 3.12 in Advanced settings.
3. Optionally add a Free plan `GROQ_API_KEY` under Secrets. Deploy and run a sample investigation.

[Streamlit deployment guide](https://docs.streamlit.io/deploy/streamlit-community-cloud/deploy-your-app/deploy) · [Community Cloud secrets](https://docs.streamlit.io/deploy/streamlit-community-cloud/deploy-your-app/secrets-management)

## License

[MIT](LICENSE)
