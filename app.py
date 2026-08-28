"""
app.py
Email Threat Detection & Forensic Intelligence Dashboard
Built for hackathon & demonstration excellence.
Run with: streamlit run app.py
"""

import os
import streamlit as st
import folium
from streamlit_folium import st_folium
from pipeline import analyze_email

# ============================================================
# PAGE CONFIG
# ============================================================
st.set_page_config(
    page_title="Email Threat & Forensic Intelligence",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ============================================================
# GLOBAL STYLE — fonts, theme, cards, animations
# ============================================================
st.markdown("""
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800;900&family=JetBrains+Mono:wght@400;600&display=swap" rel="stylesheet">
<style>

    html, body, [class*="css"]  {
        font-family: 'Inter', sans-serif;
    }

    /* ---------- Page background ---------- */
    .stApp {
        background: radial-gradient(circle at 15% 0%, #10182b 0%, #0a0f1c 45%, #060a12 100%);
    }
    .main .block-container {
        padding-top: 2rem;
        padding-bottom: 3rem;
        max-width: 1300px;
    }

    /* ---------- Hide default streamlit chrome ---------- */
    #MainMenu {visibility: hidden;}
    footer {visibility: hidden;}
    header {visibility: hidden;}

    /* ---------- Scrollbar ---------- */
    ::-webkit-scrollbar { width: 8px; height: 8px; }
    ::-webkit-scrollbar-track { background: #0a0f1c; }
    ::-webkit-scrollbar-thumb { background: #334155; border-radius: 8px; }
    ::-webkit-scrollbar-thumb:hover { background: #475569; }

    /* ---------- Sidebar ---------- */
    section[data-testid="stSidebar"] {
        background: linear-gradient(180deg, #0d1424 0%, #090e19 100%);
        border-right: 1px solid #1e293b;
    }
    .sidebar-logo {
        display: flex;
        align-items: center;
        gap: 12px;
        padding: 4px 0 18px 0;
    }
    .sidebar-logo-icon {
        width: 46px;
        height: 46px;
        border-radius: 12px;
        background: linear-gradient(135deg, #0ea5e9, #38bdf8);
        display: flex;
        align-items: center;
        justify-content: center;
        font-size: 22px;
        box-shadow: 0 0 22px rgba(56, 189, 248, 0.45);
        flex-shrink: 0;
    }
    .sidebar-logo-text-main {
        font-size: 18px;
        font-weight: 800;
        color: #f8fafc;
        line-height: 1.1;
    }
    .sidebar-logo-text-sub {
        font-size: 11px;
        color: #64748b;
        letter-spacing: 0.3px;
    }
    .sidebar-section-label {
        font-size: 11px;
        font-weight: 700;
        letter-spacing: 1.2px;
        color: #38bdf8;
        text-transform: uppercase;
        margin: 18px 0 8px 0;
    }
    .pipeline-item {
        display: flex;
        align-items: center;
        gap: 10px;
        padding: 8px 10px;
        border-radius: 8px;
        background: #101a2e;
        border: 1px solid #1e293b;
        margin-bottom: 6px;
        font-size: 12.5px;
        color: #cbd5e1;
    }
    .sidebar-footer-tag {
        margin-top: 22px;
        padding: 10px 12px;
        border-radius: 8px;
        background: rgba(56, 189, 248, 0.08);
        border: 1px dashed #1e3a5f;
        font-size: 11px;
        color: #64748b;
        text-align: center;
    }

    /* ---------- Hero header ---------- */
    .cyber-header {
        background: linear-gradient(135deg, #0f1c33 0%, #131e33 60%, #0f172a 100%);
        border: 1px solid #223049;
        border-radius: 16px;
        padding: 30px 34px;
        margin-bottom: 22px;
        box-shadow: 0 8px 32px rgba(0, 0, 0, 0.45), inset 0 1px 0 rgba(255,255,255,0.03);
        position: relative;
        overflow: hidden;
    }
    .cyber-header::before {
        content: "";
        position: absolute;
        top: -60%;
        right: -10%;
        width: 340px;
        height: 340px;
        background: radial-gradient(circle, rgba(56,189,248,0.18) 0%, rgba(56,189,248,0) 70%);
        pointer-events: none;
    }
    .cyber-eyebrow {
        display: inline-block;
        font-size: 11px;
        font-weight: 700;
        letter-spacing: 1.5px;
        color: #38bdf8;
        text-transform: uppercase;
        background: rgba(56, 189, 248, 0.1);
        border: 1px solid rgba(56, 189, 248, 0.35);
        padding: 4px 10px;
        border-radius: 999px;
        margin-bottom: 12px;
    }
    .cyber-title {
        color: #f8fafc;
        font-size: 32px;
        font-weight: 900;
        letter-spacing: -0.8px;
        margin: 0;
        display: flex;
        align-items: center;
        gap: 14px;
    }
    .cyber-title span.grad {
        background: linear-gradient(90deg, #38bdf8, #818cf8);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
    }
    .cyber-subtitle {
        color: #94a3b8;
        font-size: 14.5px;
        margin-top: 10px;
        max-width: 680px;
        line-height: 1.5;
    }

    /* ---------- Verdict banner ---------- */
    .verdict-banner {
        border-radius: 14px;
        padding: 22px 28px;
        margin-bottom: 22px;
        display: flex;
        align-items: center;
        justify-content: space-between;
        box-shadow: 0 8px 24px rgba(0, 0, 0, 0.35);
        animation: fadeIn 0.5s ease;
    }
    @keyframes fadeIn { from {opacity:0; transform: translateY(6px);} to {opacity:1; transform: translateY(0);} }
    .verdict-safe {
        background: linear-gradient(135deg, rgba(16, 185, 129, 0.12) 0%, rgba(5, 150, 105, 0.22) 100%);
        border: 1px solid #10b981;
    }
    .verdict-suspicious {
        background: linear-gradient(135deg, rgba(245, 158, 11, 0.12) 0%, rgba(217, 119, 6, 0.22) 100%);
        border: 1px solid #f59e0b;
    }
    .verdict-high-risk {
        background: linear-gradient(135deg, rgba(239, 68, 68, 0.12) 0%, rgba(220, 38, 38, 0.22) 100%);
        border: 1px solid #ef4444;
    }
    .verdict-title {
        font-size: 23px;
        font-weight: 800;
        letter-spacing: 0.2px;
        color: #f8fafc;
    }
    .verdict-desc {
        font-size: 13px;
        color: #cbd5e1;
        opacity: 0.9;
        margin-top: 5px;
        max-width: 560px;
    }
    .verdict-score {
        font-family: 'JetBrains Mono', monospace;
        font-size: 30px;
        font-weight: 800;
        color: #f8fafc;
        text-align: right;
    }
    .verdict-score-label {
        font-size: 10.5px;
        color: #94a3b8;
        text-align: right;
        letter-spacing: 0.5px;
        text-transform: uppercase;
    }

    /* ---------- Metric cards ---------- */
    .metric-card {
        background: linear-gradient(180deg, #131c30 0%, #101828 100%);
        border: 1px solid #263349;
        border-radius: 12px;
        padding: 18px 16px;
        text-align: center;
        box-shadow: 0 4px 14px rgba(0, 0, 0, 0.25);
        transition: transform 0.15s ease, border-color 0.15s ease;
    }
    .metric-card:hover {
        transform: translateY(-2px);
        border-color: #38bdf8;
    }
    .metric-label {
        font-size: 11px;
        text-transform: uppercase;
        color: #94a3b8;
        font-weight: 700;
        letter-spacing: 0.6px;
    }
    .metric-value {
        font-family: 'JetBrains Mono', monospace;
        font-size: 27px;
        font-weight: 800;
        margin: 8px 0 4px 0;
        color: #f8fafc;
    }
    .metric-sub {
        font-size: 10.5px;
        color: #64748b;
    }

    /* ---------- Badges ---------- */
    .badge {
        display: inline-block;
        padding: 4px 11px;
        border-radius: 6px;
        font-size: 11.5px;
        font-weight: 700;
        text-transform: uppercase;
        letter-spacing: 0.3px;
    }
    .badge-pass { background-color: rgba(16, 185, 129, 0.15); color: #34d399; border: 1px solid #10b981; }
    .badge-fail { background-color: rgba(239, 68, 68, 0.15); color: #f87171; border: 1px solid #ef4444; }
    .badge-warn { background-color: rgba(245, 158, 11, 0.15); color: #fbbf24; border: 1px solid #f59e0b; }

    /* ---------- Section headers inside tabs ---------- */
    .section-title {
        font-size: 15px;
        font-weight: 700;
        color: #f8fafc;
        margin: 4px 0 12px 0;
        display: flex;
        align-items: center;
        gap: 8px;
    }
    .section-title::before {
        content: "";
        width: 4px;
        height: 16px;
        background: linear-gradient(180deg, #38bdf8, #818cf8);
        border-radius: 3px;
        display: inline-block;
    }

    /* ---------- Streamlit tab styling ---------- */
    .stTabs [data-baseweb="tab-list"] {
        gap: 6px;
        background-color: #0d1424;
        padding: 6px;
        border-radius: 10px;
        border: 1px solid #1e293b;
    }
    .stTabs [data-baseweb="tab"] {
        border-radius: 8px;
        color: #94a3b8;
        font-weight: 600;
        font-size: 13.5px;
        padding: 8px 16px;
    }
    .stTabs [aria-selected="true"] {
        background-color: #1e293b !important;
        color: #38bdf8 !important;
        box-shadow: inset 0 0 0 1px #334155;
    }

    /* ---------- Buttons ---------- */
    div.stButton > button {
        border-radius: 10px !important;
        font-weight: 700 !important;
        letter-spacing: 0.3px;
        border: none !important;
        background: linear-gradient(90deg, #0ea5e9, #38bdf8) !important;
        box-shadow: 0 6px 18px rgba(14, 165, 233, 0.35);
        transition: transform 0.12s ease, box-shadow 0.12s ease;
    }
    div.stButton > button:hover {
        transform: translateY(-1px);
        box-shadow: 0 10px 24px rgba(14, 165, 233, 0.45);
    }

    /* ---------- Misc text elements ---------- */
    code { color: #38bdf8 !important; }
    .footer-tag {
        text-align: center;
        color: #475569;
        font-size: 11.5px;
        margin-top: 40px;
        padding-top: 18px;
        border-top: 1px solid #1e293b;
    }
</style>
""", unsafe_allow_html=True)

# ============================================================
# SIDEBAR
# ============================================================
with st.sidebar:
    st.markdown("""
    <div class="sidebar-logo">
        <div class="sidebar-logo-icon">🛡️</div>
        <div>
            <div class="sidebar-logo-text-main">Cyber Threat Lab</div>
            <div class="sidebar-logo-text-sub">Multi-Vector Forensic Engine v1.0</div>
        </div>
    </div>
    """, unsafe_allow_html=True)

    st.markdown('<div class="sidebar-section-label">📥 Input Source</div>', unsafe_allow_html=True)
    input_mode = st.radio(
        "Choose Input Method",
        ["Upload .eml File", "Paste Raw Source", "Demo Sample Email"],
        label_visibility="collapsed",
    )

    raw_text = None

    if input_mode == "Upload .eml File":
        uploaded_file = st.file_uploader("Select an .eml or .txt email file", type=["eml", "txt", "msg"])
        if uploaded_file is not None:
            raw_text = uploaded_file.read().decode(errors="ignore")
            st.success(f"Loaded {uploaded_file.name} ({len(raw_text)} bytes)")

    elif input_mode == "Paste Raw Source":
        pasted = st.text_area(
            "Paste raw email text (headers + body):",
            height=220,
            placeholder="Received: from ...\nFrom: ...\nSubject: ...",
        )
        if pasted.strip():
            raw_text = pasted

    elif input_mode == "Demo Sample Email":
        sample_path = "sample_email.eml"
        if os.path.exists(sample_path):
            with open(sample_path, "r", errors="ignore") as f:
                raw_text = f.read()
            st.info("Loaded pre-configured synthetic phishing test email (`sample_email.eml`).")
        else:
            st.error("`sample_email.eml` not found in working directory.")

    st.markdown('<div class="sidebar-section-label">⚙️ Engine Pipeline Vectors</div>', unsafe_allow_html=True)
    st.markdown("""
    <div class="pipeline-item">🔍&nbsp; Header &amp; Hop Forensics</div>
    <div class="pipeline-item">🛡️&nbsp; SPF / DMARC / DKIM Checks</div>
    <div class="pipeline-item">🤖&nbsp; TF-IDF Phishing Classifier</div>
    <div class="pipeline-item">🌐&nbsp; WHOIS Domain Age Intel</div>
    <div class="pipeline-item">🌍&nbsp; IP Geolocation Mapping</div>
    """, unsafe_allow_html=True)

    st.markdown('<div class="sidebar-footer-tag">SIH26106 &middot; Cybersecurity Track</div>', unsafe_allow_html=True)

# ============================================================
# HERO HEADER
# ============================================================
st.markdown("""
<div class="cyber-header">
    <div class="cyber-eyebrow">Real-Time Forensic Intelligence</div>
    <div class="cyber-title">🛡️ <span class="grad">Email Threat Detection</span> &amp; Forensic Intelligence</div>
    <div class="cyber-subtitle">
        Multi-vector email authentication, header hop tracing, WHOIS domain intelligence,
        IP geolocation, and NLP-based phishing classification — in one unified dashboard.
    </div>
</div>
""", unsafe_allow_html=True)

# ============================================================
# ANALYSIS TRIGGER
# ============================================================
analyze_button = st.button("🚀  Analyze Email Threat", type="primary", use_container_width=True)

if raw_text or analyze_button:
    if raw_text is None:
        st.warning("Please upload an .eml file or select demo mode from the sidebar.")
    else:
        with st.spinner("Running multi-vector forensic pipeline..."):
            try:
                result = analyze_email(raw_text)
            except Exception as e:
                st.error(f"⚠️ Analysis failed: {e}")
                st.stop()

        score = result.get("fraud_score", 0.0)
        nlp_score = result.get("nlp_phishing_probability", 0.0)
        auth = result.get("auth", {})
        domain = result.get("domain", {})
        geo = result.get("geo", {})
        header = result.get("header", {})

        # ---------- Verdict classification ----------
        if score >= 0.65:
            verdict_class = "verdict-high-risk"
            verdict_label = "🔴 HIGH RISK / PHISHING DETECTED"
            verdict_desc = "CRITICAL THREAT: Multiple high-confidence risk indicators detected (e.g. failed authentication, suspicious body phrasing, or new domain)."
        elif score >= 0.35:
            verdict_class = "verdict-suspicious"
            verdict_label = "🟠 SUSPICIOUS / ELEVATED RISK"
            verdict_desc = "ELEVATED ANOMALY: Moderate risk signals detected. Verify sender identity before opening attachments or clicking links."
        else:
            verdict_class = "verdict-safe"
            verdict_label = "🟢 SAFE / LOW RISK"
            verdict_desc = "LOW RISK: Email passed authentication and text classification checks without major threat flags."

        st.markdown(f"""
        <div class="verdict-banner {verdict_class}">
            <div>
                <div class="verdict-title">{verdict_label}</div>
                <div class="verdict-desc">{verdict_desc}</div>
            </div>
            <div>
                <div class="verdict-score">{score:.2f}<span style="font-size:16px; color:#64748b;"> / 1.00</span></div>
                <div class="verdict-score-label">Fraud Risk Score</div>
            </div>
        </div>
        """, unsafe_allow_html=True)

        # ---------- Metric cards ----------
        m1, m2, m3, m4 = st.columns(4)

        with m1:
            st.markdown(f"""
            <div class="metric-card">
                <div class="metric-label">Fraud Risk Score</div>
                <div class="metric-value" style="color: {'#f87171' if score>=0.65 else '#fbbf24' if score>=0.35 else '#34d399'};">{score:.2f}</div>
                <div class="metric-sub">0 = Safe &nbsp;|&nbsp; 1 = High Threat</div>
            </div>
            """, unsafe_allow_html=True)

        with m2:
            st.markdown(f"""
            <div class="metric-card">
                <div class="metric-label">NLP Phishing Prob.</div>
                <div class="metric-value" style="color: {'#f87171' if nlp_score>=0.6 else '#34d399'};">{nlp_score*100:.1f}%</div>
                <div class="metric-sub">Text Intent Classifier</div>
            </div>
            """, unsafe_allow_html=True)

        with m3:
            auth_score = auth.get("auth_health_score", 0.0)
            st.markdown(f"""
            <div class="metric-card">
                <div class="metric-label">Auth Health Score</div>
                <div class="metric-value" style="color: {'#34d399' if auth_score>=0.7 else '#fbbf24' if auth_score>=0.3 else '#f87171'};">{auth_score*100:.0f}%</div>
                <div class="metric-sub">SPF + DMARC + DKIM</div>
            </div>
            """, unsafe_allow_html=True)

        with m4:
            origin_location = f"{geo.get('city')}, {geo.get('country')}" if geo and geo.get('city') else (header.get("origin_ip_guess") or "Unknown")
            st.markdown(f"""
            <div class="metric-card">
                <div class="metric-label">Traced Origin</div>
                <div class="metric-value" style="font-size: 17px; line-height: 1.5; color: #38bdf8;">{origin_location}</div>
                <div class="metric-sub">Origin IP Geolocation</div>
            </div>
            """, unsafe_allow_html=True)

        st.markdown("<br>", unsafe_allow_html=True)

        # ---------- Tabbed forensic suite ----------
        tab_summary, tab_auth, tab_nlp, tab_geo, tab_raw = st.tabs([
            "📊 Threat Summary",
            "🔐 Auth & Domain Intel",
            "🤖 NLP Phishing Analysis",
            "🌍 Origin Geolocation Map",
            "🔬 Header Forensics & Raw Data"
        ])

        # ---- Summary ----
        with tab_summary:
            c1, c2 = st.columns([1, 1])
            with c1:
                st.markdown('<div class="section-title">Risk Weight Breakdown</div>', unsafe_allow_html=True)
                st.progress(score)

                auth_comp = (1 - auth.get("auth_health_score", 0.0)) * 0.30
                nlp_comp = nlp_score * 0.35
                dom_comp = 0.20 if domain.get("is_new_domain") else 0.0
                geo_comp = 0.5 * 0.15 if geo is None else 0.0

                st.markdown(f"""
                <div style="font-size:13.5px; line-height:2.1; color:#cbd5e1;">
                    <b>Authentication Risk</b> (30% weight): <code>{auth_comp:.3f}</code><br>
                    <b>NLP Phishing Risk</b> (35% weight): <code>{nlp_comp:.3f}</code><br>
                    <b>Domain Age Risk</b> (20% weight): <code>{dom_comp:.3f}</code><br>
                    <b>Geolocation Penalty</b> (15% weight): <code>{geo_comp:.3f}</code>
                </div>
                """, unsafe_allow_html=True)

            with c2:
                st.markdown('<div class="section-title">Recommended Actions</div>', unsafe_allow_html=True)
                if score >= 0.65:
                    st.error("⚠️ **CRITICAL WARNING**: Do not open links, download attachments, or reply to this message.")
                    st.markdown("""
                    - **Quarantine Email** — isolate message from inbox immediately.
                    - **Block Domain** — add sender domain to organization firewall blacklist.
                    - **Notify SOC** — alert Security Operations Team of potential targeted phishing.
                    """)
                elif score >= 0.35:
                    st.warning("⚡ **ELEVATED CAUTION**: Verify sender details out-of-band before taking action.")
                    st.markdown("""
                    - **Verify Sender** — check if From address matches Reply-To address.
                    - **Inspect Links** — hover over URLs without clicking to verify real destinations.
                    """)
                else:
                    st.success("✅ **SAFE**: No anomalous threat markers detected.")
                    st.markdown("""
                    - Email passed SPF, DMARC, and DKIM presence validation.
                    - Text body exhibits standard non-malicious language patterns.
                    """)

        # ---- Auth & domain ----
        with tab_auth:
            col_a, col_b = st.columns(2)

            with col_a:
                st.markdown('<div class="section-title">Authentication Protocols</div>', unsafe_allow_html=True)

                spf_info = auth.get("spf", {})
                spf_badge = '<span class="badge badge-pass">PASS</span>' if spf_info.get("present") else '<span class="badge badge-fail">FAIL / MISSING</span>'
                st.markdown(f"**SPF Record**: {spf_badge}", unsafe_allow_html=True)
                if spf_info.get("record"):
                    st.code(spf_info["record"], language="dns")
                else:
                    st.caption("No valid SPF (v=spf1) TXT record found on domain.")

                st.markdown("---")

                dmarc_info = auth.get("dmarc", {})
                dmarc_policy = dmarc_info.get("policy", "None")
                dmarc_badge = '<span class="badge badge-pass">ENFORCED</span>' if dmarc_info.get("present") and dmarc_policy in ("quarantine", "reject") else ('<span class="badge badge-warn">NONE</span>' if dmarc_info.get("present") else '<span class="badge badge-fail">FAIL / MISSING</span>')
                st.markdown(f"**DMARC Policy**: {dmarc_badge}", unsafe_allow_html=True)
                if dmarc_info.get("record"):
                    st.code(dmarc_info["record"], language="dns")
                else:
                    st.caption("No valid DMARC (v=dmarc1) record found on _dmarc.<domain>.")

                st.markdown("---")

                dkim_info = auth.get("dkim", {})
                dkim_badge = '<span class="badge badge-pass">HEADER PRESENT</span>' if dkim_info.get("present") else '<span class="badge badge-fail">HEADER MISSING</span>'
                st.markdown(f"**DKIM Signature**: {dkim_badge}", unsafe_allow_html=True)
                if dkim_info.get("present"):
                    st.write(f"- Selector: `{dkim_info.get('selector')}`")
                    st.write(f"- Claimed Domain: `{dkim_info.get('domain')}`")

            with col_b:
                st.markdown('<div class="section-title">WHOIS Domain Intelligence</div>', unsafe_allow_html=True)
                dom_name = domain.get("domain", "Unknown")
                age = domain.get("age_days")
                is_new = domain.get("is_new_domain")

                st.write(f"**Target Domain**: `{dom_name}`")

                if age is not None:
                    st.metric("Domain Age", f"{age} Days")
                    if is_new:
                        st.error("🚨 **NEW DOMAIN ALERT**: Domain registered less than 30 days ago!")
                    else:
                        st.success("✅ Established domain registration history.")
                else:
                    st.info("ℹ️ Domain age could not be retrieved via WHOIS (lookup restricted or privacy protected).")

        # ---- NLP ----
        with tab_nlp:
            st.markdown('<div class="section-title">Text Classification Intelligence</div>', unsafe_allow_html=True)
            col_n1, col_n2 = st.columns([1, 1])

            with col_n1:
                st.markdown("#### Classifier Confidence Gauge")
                st.metric("Phishing Probability", f"{nlp_score * 100:.1f}%")
                st.progress(nlp_score)

                if nlp_score > 0.7:
                    st.error("🔴 High concentration of urgency / phishing keywords identified.")
                elif nlp_score > 0.4:
                    st.warning("🟠 Moderate presence of promotional or suspicious phrasing.")
                else:
                    st.success("🟢 Standard informational content structure.")

            with col_n2:
                st.markdown("#### Vectorizer Information")
                st.write("- **Model Type**: TF-IDF Vectorizer + Logistic Regression")
                st.write("- **Feature Dimensions**: Max 20,000 N-Gram tokens")
                st.write("- **Stopping Rules**: Standard English stop-word filtering")

        # ---- Geo ----
        with tab_geo:
            st.markdown('<div class="section-title">Traced Origin &amp; Network Intelligence</div>', unsafe_allow_html=True)
            if geo and geo.get("lat") and geo.get("lon"):
                col_g1, col_g2 = st.columns([1, 2])
                with col_g1:
                    st.write(f"**IP Address**: `{geo.get('ip')}`")
                    st.write(f"**City**: `{geo.get('city')}`")
                    st.write(f"**Region**: `{geo.get('region')}`")
                    st.write(f"**Country**: `{geo.get('country')}`")
                    st.write(f"**ISP / Org**: `{geo.get('org')}`")
                    st.write(f"**Coordinates**: `{geo.get('lat')}, {geo.get('lon')}`")

                with col_g2:
                    m = folium.Map(location=[geo["lat"], geo["lon"]], zoom_start=6, tiles="OpenStreetMap")
                    folium.Marker(
                        [geo["lat"], geo["lon"]],
                        popup=f"Origin IP: {geo.get('ip')}\n{geo.get('city')}, {geo.get('country')}",
                        tooltip=f"{geo.get('city')}, {geo.get('country')}",
                        icon=folium.Icon(color="red" if score >= 0.5 else "blue", icon="warning-sign" if score >= 0.5 else "info-sign")
                    ).add_to(m)
                    st_folium(m, width="100%", height=350)
            else:
                st.warning("Unable to resolve origin IP geolocation. The email may have originated from internal private relays (10.x.x.x, 192.168.x.x).")

        # ---- Raw / headers ----
        with tab_raw:
            st.markdown('<div class="section-title">Header Forensic Analysis</div>', unsafe_allow_html=True)
            st.write(f"- **From Address**: `{header.get('from')}`")
            st.write(f"- **Sender Domain**: `{header.get('sender_domain')}`")
            st.write(f"- **Subject Line**: `{header.get('subject')}`")
            st.write(f"- **Message-ID**: `{header.get('message_id')}`")
            st.write(f"- **Reply-To**: `{header.get('reply_to')}`")
            st.write(f"- **Received Hops Count**: `{header.get('received_hops')}`")
            st.write(f"- **Guessed Origin Public IP**: `{header.get('origin_ip_guess')}`")

            if header.get("from") and header.get("reply_to") and header.get("from") != header.get("reply_to"):
                st.warning(f"⚠️ **REPLY-TO MISMATCH**: Reply-To (`{header.get('reply_to')}`) differs from From (`{header.get('from')}`).")

            st.markdown("---")
            st.markdown('<div class="section-title">Complete JSON Audit Report</div>', unsafe_allow_html=True)
            st.json(result)

else:
    st.info("👈 Upload an .eml file or select **Demo Sample Email** from the sidebar, then click **Analyze Email Threat**.")

st.markdown('<div class="footer-tag">SIH26106 &middot; Email Threat Detection &amp; Forensic Intelligence &middot; Built with Streamlit</div>', unsafe_allow_html=True)