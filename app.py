"""AI-Based Privacy Risk Detector & Secure LLM Proxy - Streamlit Dashboard.

Interactive web UI providing:
1. PII Detection, Highlight View & Interactive Redaction (.txt export)
2. Regulatory Compliance Audit (GDPR, HIPAA, PCI-DSS)
3. 4-Stage Transparent Reversible Gemini Chat Playground
"""

import html
import os
import uuid
import streamlit as st

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass


from privacy_core.compliance.reporter import ComplianceReporter
from privacy_core.detector.presidio_engine import HybridPIIDetector
from privacy_core.detector.risk_scorer import RiskScorer
from privacy_core.ingestion import compute_document_hash, normalize_text, read_uploaded_txt
from privacy_core.llm.gemini_client import GeminiProxyClient
from privacy_core.models import (
    DetectedEntity,
    RedactionRequest,
    RedactionStrategy,
    RiskLevel,
)
from privacy_core.redaction.redactor import TextRedactor
from privacy_core.sanitization.local_generator import LocalDummyGenerator
from privacy_core.sanitization.rehydrator import ResponseRehydrator
from privacy_core.sanitization.sanitizer import PromptSanitizer
from privacy_core.sanitization.vault import EphemeralSessionVault

# ---------------------------------------------------------
# Page Configuration & Styling
# ---------------------------------------------------------
st.set_page_config(
    page_title="Avaran — AI Privacy Risk Detector & Secure LLM Proxy",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)

# Custom CSS for modern security dashboard styling
st.markdown(
    """
    <style>
    .metric-card {
        background-color: rgba(128, 128, 128, 0.10);
        color: inherit;
        border-radius: 8px;
        padding: 16px;
        border-left: 5px solid #3498db;
        box-shadow: 0 1px 3px rgba(0,0,0,0.1);
    }
    .badge-critical {
        background-color: #ff4b4b;
        color: white;
        padding: 3px 8px;
        border-radius: 4px;
        font-weight: bold;
        font-size: 0.85em;
    }
    .badge-high {
        background-color: #ff8c00;
        color: white;
        padding: 3px 8px;
        border-radius: 4px;
        font-weight: bold;
        font-size: 0.85em;
    }
    .badge-medium {
        background-color: #f1c40f;
        color: #2c3e50;
        padding: 3px 8px;
        border-radius: 4px;
        font-weight: bold;
        font-size: 0.85em;
    }
    .badge-low {
        background-color: #3498db;
        color: white;
        padding: 3px 8px;
        border-radius: 4px;
        font-weight: bold;
        font-size: 0.85em;
    }
    .highlight-critical {
        background-color: rgba(255, 75, 75, 0.25);
        border-bottom: 2px solid #ff4b4b;
        padding: 1px 4px;
        border-radius: 3px;
        font-weight: 500;
    }
    .highlight-high {
        background-color: rgba(255, 140, 0, 0.25);
        border-bottom: 2px solid #ff8c00;
        padding: 1px 4px;
        border-radius: 3px;
        font-weight: 500;
    }
    .highlight-medium {
        background-color: rgba(241, 196, 15, 0.3);
        border-bottom: 2px solid #f1c40f;
        padding: 1px 4px;
        border-radius: 3px;
        font-weight: 500;
    }
    .highlight-low {
        background-color: rgba(52, 152, 219, 0.25);
        border-bottom: 2px solid #3498db;
        padding: 1px 4px;
        border-radius: 3px;
        font-weight: 500;
    }
    .pipeline-step {
        border: 1px solid rgba(128, 128, 128, 0.35);
        border-radius: 8px;
        padding: 14px;
        margin-bottom: 12px;
        background-color: rgba(128, 128, 128, 0.08);
        color: inherit;
    }
    .highlight-container {
        background-color: rgba(128, 128, 128, 0.10);
        color: inherit;
        padding: 15px;
        border-radius: 8px;
        border: 1px solid rgba(128, 128, 128, 0.35);
        line-height: 1.8;
        max-height: 280px;
        overflow-y: auto;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

# ---------------------------------------------------------
# Singleton Component Initializers
# ---------------------------------------------------------
@st.cache_resource
def get_vault() -> EphemeralSessionVault:
    ttl = int(os.getenv("SESSION_VAULT_TTL_SECONDS", "900"))
    return EphemeralSessionVault(ttl_seconds=ttl)

@st.cache_resource
def get_dummy_generator() -> LocalDummyGenerator:
    model_path = os.getenv("LITERT_GEMMA_MODEL_PATH")
    return LocalDummyGenerator(litert_model_path=model_path)

@st.cache_resource
def get_detector() -> HybridPIIDetector:
    return HybridPIIDetector()

@st.cache_resource
def get_risk_scorer() -> RiskScorer:
    return RiskScorer()

@st.cache_resource
def get_redactor() -> TextRedactor:
    return TextRedactor()

@st.cache_resource
def get_compliance_reporter() -> ComplianceReporter:
    return ComplianceReporter()

# Initialize session state variables
if "session_id" not in st.session_state:
    st.session_state["session_id"] = f"sess_{uuid.uuid4().hex[:10]}"

if "raw_text" not in st.session_state:
    st.session_state["raw_text"] = ""

if "detected_entities" not in st.session_state:
    st.session_state["detected_entities"] = []

if "risk_assessment" not in st.session_state:
    st.session_state["risk_assessment"] = None

if "redacted_text" not in st.session_state:
    st.session_state["redacted_text"] = ""

if "chat_history" not in st.session_state:
    st.session_state["chat_history"] = []

vault = get_vault()
dummy_generator = get_dummy_generator()
detector = get_detector()
risk_scorer = get_risk_scorer()
redactor = get_redactor()
compliance_reporter = get_compliance_reporter()

# ---------------------------------------------------------
# Environment Defaults (Sidebar removed)
# ---------------------------------------------------------
gemini_key = os.getenv("GEMINI_API_KEY", "")
model_choice = os.getenv("GEMINI_MODEL_ID", "gemini-2.5-flash")


# ---------------------------------------------------------
# Main Multi-Tab Navigation
# ---------------------------------------------------------
tab_inspect, tab_chat = st.tabs([
    "🔍 Document Inspector, Redactor & Compliance",
    "💬 Secure Gemini Gateway Chat",
])

# =========================================================
# TAB 1: PII Inspector, Redactor & Compliance Audit
# =========================================================
with tab_inspect:
    st.header("Document Privacy Inspector, Redactor & Compliance")
    st.caption("Scan text or .txt files for sensitive data, apply redactions, and audit GDPR / HIPAA / PCI-DSS compliance.")

    col_input, col_meta = st.columns([2, 1])

    with col_input:
        uploaded_file = st.file_uploader("Upload .txt file", type=["txt"])
        if uploaded_file is not None:
            file_bytes = uploaded_file.read()
            st.session_state["raw_text"] = read_uploaded_txt(file_bytes)

        user_text = st.text_area(
            "Document Text",
            value=st.session_state["raw_text"],
            height=200,
            placeholder="Paste text or document prompt containing sensitive information here...",
        )
        st.session_state["raw_text"] = user_text

        col_scan_btn, col_clear_btn = st.columns([1, 1])
        with col_scan_btn:
            scan_clicked = st.button("🔎 Scan for Privacy Risks", type="primary", use_container_width=True)
        with col_clear_btn:
            if st.button("Clear Input", use_container_width=True):
                st.session_state["raw_text"] = ""
                st.session_state["detected_entities"] = []
                st.session_state["risk_assessment"] = None
                st.session_state["redacted_text"] = ""
                st.rerun()

    if scan_clicked and user_text.strip():
        with st.spinner("Analyzing text with Hybrid NLP & Pattern Rules..."):
            norm_text = normalize_text(user_text)
            entities = detector.detect(norm_text)
            assessment = risk_scorer.assess(entities)
            st.session_state["detected_entities"] = entities
            st.session_state["risk_assessment"] = assessment

    # Summary Metrics Card
    with col_meta:
        if st.session_state["risk_assessment"]:
            ra = st.session_state["risk_assessment"]
            st.markdown("### Privacy Risk Assessment")

            # Risk level badge styling
            badge_class = f"badge-{ra.risk_level.value.lower()}"
            st.markdown(
                f"Overall Risk: <span class='{badge_class}'>{ra.risk_level.value}</span>",
                unsafe_allow_html=True,
            )
            st.metric("Document Risk Score", f"{ra.document_risk_score} / 100")
            st.metric("Total Sensitive Entities", ra.total_entities)

            # Breakdown
            st.write(f"- **Critical**: {ra.critical_count}")
            st.write(f"- **High**: {ra.high_count}")
            st.write(f"- **Medium**: {ra.medium_count}")
            st.write(f"- **Low**: {ra.low_count}")
            st.caption(f"💡 {ra.summary_recommendation}")
        else:
            st.info("Paste or load a document and click **'Scan for Privacy Risks'** to see metrics.")

    # Highlighting & Redaction Section
    if st.session_state["detected_entities"]:
        st.divider()
        st.subheader("Highlighted Sensitive Data Spans")

        # Render HTML color-highlighted text preview
        highlighted_html = html.escape(st.session_state["raw_text"])
        # Substitute spans in reverse order
        sorted_for_highlight = sorted(st.session_state["detected_entities"], key=lambda e: e.start_char, reverse=True)
        raw = st.session_state["raw_text"]
        html_pieces = []
        last_idx = len(raw)

        for ent in sorted_for_highlight:
            severity_class = f"highlight-{ent.risk_level.value.lower()}"
            # Extract plain substrings
            after = html.escape(raw[ent.end_char:last_idx])
            span = html.escape(raw[ent.start_char:ent.end_char])
            span_html = f"<span class='{severity_class}' title='{ent.entity_type} ({ent.risk_level.value})'>{span} <small>[{ent.entity_type}]</small></span>"
            html_pieces.append(after)
            html_pieces.append(span_html)
            last_idx = ent.start_char

        html_pieces.append(html.escape(raw[:last_idx]))
        html_preview = "".join(reversed(html_pieces)).replace("\n", "<br>")

        st.markdown(
            f"<div class='highlight-container'>{html_preview}</div>",
            unsafe_allow_html=True,
        )

        st.divider()
        st.subheader("Interactive Redaction Studio")

        col_redact_opts, col_redact_out = st.columns([1, 1])

        with col_redact_opts:
            redact_strategy_str = st.radio(
                "Redaction Strategy",
                options=["BLACK_BOX", "TAGGED", "PARTIAL"],
                index=0,
                format_func=lambda s: {
                    "BLACK_BOX": "Black-Box Masking (e.g., ████ ████)",
                    "TAGGED": "Categorical Tags (e.g., [REDACTED: CREDIT CARD])",
                    "PARTIAL": "Contextual Partial Masking (e.g., ****-****-****-0366)",
                }[s],
            )

            st.write("**Select Entities to Redact** (uncheck to exempt):")
            selected_ids = []
            with st.container(height=220):
                for ent in st.session_state["detected_entities"]:
                    is_checked = st.checkbox(
                        f"**{ent.text}** — *{ent.entity_type}* ({ent.risk_level.value})",
                        value=True,
                        key=f"chk_{ent.id}",
                    )
                    if is_checked:
                        selected_ids.append(ent.id)

            if st.button("🛡️ Execute Redaction", type="primary", use_container_width=True):
                req = RedactionRequest(
                    text=st.session_state["raw_text"],
                    entities=st.session_state["detected_entities"],
                    strategy=RedactionStrategy(redact_strategy_str),
                    selected_entity_ids=selected_ids,
                )
                resp = redactor.redact(req)
                st.session_state["redacted_text"] = resp.redacted_text
                st.success(f"Redacted {resp.redacted_count} sensitive entities successfully!")

        with col_redact_out:
            st.write("**Redacted Document Output:**")
            st.text_area(
                "Redacted Output",
                value=st.session_state["redacted_text"],
                height=280,
                placeholder="Click 'Execute Redaction' to generate sanitized text...",
                label_visibility="collapsed",
            )

            if st.session_state["redacted_text"]:
                st.download_button(
                    label="📥 Download Redacted .txt Document",
                    data=st.session_state["redacted_text"],
                    file_name="redacted_document.txt",
                    mime="text/plain",
                    use_container_width=True,
                )

    # ---------------------------------------------------------
    # Merged Regulatory Privacy Compliance Audit
    # ---------------------------------------------------------
    if st.session_state["risk_assessment"] is not None:
        st.divider()
        st.subheader("Regulatory Privacy Compliance Audit")
        st.caption("Validation against GDPR (Articles 4 & 9), HIPAA Safe Harbor (18 rules), and PCI-DSS Requirement 3.4.")

        text_to_audit = st.session_state["raw_text"]
        entities_to_audit = st.session_state["detected_entities"]
        risk_to_audit = st.session_state["risk_assessment"]

        report = compliance_reporter.generate_report(text_to_audit, entities_to_audit, risk_to_audit)

        col_g, col_h, col_p = st.columns(3)
        with col_g:
            if report.gdpr_compliant:
                st.success("**GDPR: COMPLIANT**\n\nNo unredacted Art. 4/9 personal or health data.")
            else:
                st.error("**GDPR: NON-COMPLIANT**\n\nPersonal identifiers or special category data detected.")

        with col_h:
            if report.hipaa_compliant:
                st.success("**HIPAA: COMPLIANT**\n\nNo PHI co-occurs with direct identifiers.")
            else:
                st.error("**HIPAA: NON-COMPLIANT**\n\nPHI co-occurs with direct Safe Harbor identifiers.")

        with col_p:
            if report.pci_dss_compliant:
                st.success("**PCI-DSS: COMPLIANT**\n\nNo unencrypted Primary Account Numbers detected.")
            else:
                st.error("**PCI-DSS: NON-COMPLIANT**\n\nUnencrypted cardholder or bank data present.")

        with st.expander("📋 Audit Details, Metadata & Findings", expanded=False):
            st.write(f"- **Audit UUID**: `{report.audit_id}`")
            st.write(f"- **Document SHA-256 Hash**: `{report.document_hash}`")
            st.write(f"- **Timestamp (UTC)**: `{report.timestamp}`")
            st.divider()
            if not report.findings:
                st.success("No compliance violations identified in the scanned document.")
            else:
                for f in report.findings:
                    st.warning(
                        f"**{f.standard.value} — {f.rule_id} ({f.severity.value})** | "
                        f"Matched: {f.matched_entities_count}\n\n{f.description}"
                    )

        col_dl_md, col_dl_json = st.columns(2)
        with col_dl_md:
            md_report = compliance_reporter.format_markdown_report(report)
            st.download_button(
                "📥 Download Markdown Report (.md)",
                data=md_report,
                file_name=f"compliance_audit_{report.audit_id}.md",
                mime="text/markdown",
                use_container_width=True,
            )
        with col_dl_json:
            json_report = compliance_reporter.export_json_report(report)
            st.download_button(
                "📥 Download JSON Audit (.json)",
                data=json_report,
                file_name=f"compliance_audit_{report.audit_id}.json",
                mime="application/json",
                use_container_width=True,
            )

# =========================================================
# TAB 3: Secure Reversible Gemini Gateway Chat
# =========================================================
with tab_chat:
    st.header("Secure Gemini Gateway Chat (Zero-Exposure Proxy)")
    st.caption(
        "Prompts are sanitized locally with on-device dummy data before reaching Gemini. "
        "Original sensitive data is seamlessly restored into Gemini's response upon return."
    )

    user_prompt = st.text_input(
        "Enter your prompt for Gemini:",
        placeholder="e.g., Summarize the clinical diagnosis and next steps for the patient mentioned in the document.",
    )

    attach_doc = st.checkbox("Attach current scanned document context to prompt", value=True)

    if st.button("🚀 Send Secure Prompt to Gemini", type="primary"):
        if not user_prompt.strip():
            st.warning("Please enter a prompt first.")
        else:
            session_id = st.session_state["session_id"]

            # 1. Prepare full text payload
            combined_prompt = user_prompt
            if attach_doc and st.session_state["raw_text"]:
                combined_prompt = f"{user_prompt}\n\nDocument Context:\n{st.session_state['raw_text']}"

            # 2. Detect all sensitive entities in the combined prompt
            with st.spinner("Step 1: Detecting sensitive PII in prompt..."):
                prompt_entities = detector.detect(combined_prompt)

            # 3. Sanitize using Local Dummy Generator & Ephemeral Vault
            with st.spinner(f"Step 2: Generating local dummy surrogates via {dummy_generator.active_backend_name}..."):
                sanitizer = PromptSanitizer(vault=vault, generator=dummy_generator)
                sanitized_payload = sanitizer.sanitize(
                    combined_prompt, prompt_entities, session_id=session_id
                )

            # 4. Dispatch sanitized dummy prompt to Google Gemini (with Local Gemma fallback)
            with st.spinner(f"Step 3: Dispatching sanitized prompt to Google Gemini ({model_choice})..."):
                gemini_client = GeminiProxyClient(
                    api_key=gemini_key,
                    model_id=model_choice,
                    local_gemma=dummy_generator.litert_engine,
                )
                try:
                    raw_gemini_response = gemini_client.send_sanitized_prompt(
                        sanitized_prompt=sanitized_payload.sanitized_text,
                        system_instruction=(
                            "You are a helpful and concise assistant. Analyze the user prompt and context thoroughly."
                        ),
                    )
                except Exception as e:
                    st.error(f"Error communicating with Gemini: {e}")
                    raw_gemini_response = ""

            # 5. Rehydrate Gemini response back to real data
            if raw_gemini_response:
                with st.spinner("Step 4: Rehydrating response with original real data..."):
                    rehydrator = ResponseRehydrator(vault=vault)
                    rehydrated_resp = rehydrator.rehydrate(
                        raw_gemini_response, session_id=session_id
                    )

                # Store in session chat history
                st.session_state["chat_history"].append({
                    "original_prompt": combined_prompt,
                    "sanitized_prompt": sanitized_payload.sanitized_text,
                    "raw_response": raw_gemini_response,
                    "final_response": rehydrated_resp.rehydrated_text,
                    "mappings": sanitized_payload.mapping_table,
                    "provider": gemini_client.last_provider_used,
                })

    # Render 4-Stage Transparent Pipeline for Recent Chat Messages
    if st.session_state["chat_history"]:
        st.divider()
        st.subheader("Transparent 4-Stage Privacy Pipeline View")

        for idx, item in enumerate(reversed(st.session_state["chat_history"])):
            provider_label = item.get("provider", "Gemini")
            with st.expander(f"Interaction #{len(st.session_state['chat_history']) - idx} — {provider_label}", expanded=(idx == 0)):
                col1, col2 = st.columns(2)

                with col1:
                    st.markdown("**1. Original Prompt (With Real Sensitive PII)**")
                    st.code(item["original_prompt"], language="text")

                    st.markdown("**2. Sanitized Prompt Sent to Cloud Gemini (Dummy Data Only)**")
                    st.code(item["sanitized_prompt"], language="text")

                with col2:
                    st.markdown("**3. Raw Gemini Response (Cloud Output with Dummy Data)**")
                    st.code(item["raw_response"], language="text")

                    st.markdown("**4. Rehydrated Final Output (Real Data Restored)**")
                    st.success(item["final_response"])

                # Token Mapping Table
                st.markdown("**Ephemeral Session Vault Token Mapping:**")
                if item["mappings"]:
                    mapping_rows = [
                        {"Dummy Surrogate (Sent to Gemini)": k, "Original Real Value (Restored)": v}
                        for k, v in item["mappings"].items()
                    ]
                    st.table(mapping_rows)
                else:
                    st.info("No sensitive PII detected in this exchange.")
