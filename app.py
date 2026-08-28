"""
app.py
Email Threat Detection & Forensic Intelligence Dashboard
Built for hackathon & demonstration excellence.
Run with: streamlit run app.py
"""

import os
import json
import streamlit as st
import folium
from streamlit_folium import st_folium
from pipeline import analyze_email

# Configure Streamlit Page
st.set_page_config(
    page_title="Email Threat & Forensic Intelligence",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Apply Custom Cyber Security Dark Theme CSS
st.markdown("""
<style>
    /* Global Page Styling */
    .main {
        background-color: #0b0f19;
        color: #e2e8f0;
    }
    .stApp {
        background-color: #0b0f19;
    }
    
    /* Header Card */
    .cyber-header {
        background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%);
        border: 1px solid #334155;
        border-radius: 12px;
        padding: 24px;
        margin-bottom: 24px;
        box-shadow: 0 4px 20px rgba(0, 0, 0, 0.4);
    }
    .cyber-title {
        color: #38bdf8;
        font-size: 28px;
        font-weight: 800;
        letter-spacing: -0.5px;
        margin: 0;
        display: flex;
        align-items: center;
        gap: 12px;
    }
    .cyber-subtitle {
        color: #94a3b8;
        font-size: 14px;
        margin-top: 6px;
    }
    
    /* Verdict Banners */
    .verdict-banner {
        border-radius: 10px;
        padding: 18px 24px;
        margin-bottom: 24px;
        display: flex;
        align-items: center;
        justify-content: space-between;
        box-shadow: 0 4px 14px rgba(0, 0, 0, 0.3);
    }
    .verdict-safe {
        background: linear-gradient(135deg, rgba(16, 185, 129, 0.15) 0%, rgba(5, 150, 105, 0.25) 100%);
        border: 2px solid #10b981;
        color: #34d399;
    }
    .verdict-suspicious {
        background: linear-gradient(135deg, rgba(245, 158, 11, 0.15) 0%, rgba(217, 119, 6, 0.25) 100%);
        border: 2px solid #f59e0b;
        color: #fbbf24;
    }
    .verdict-high-risk {
        background: linear-gradient(135deg, rgba(239, 68, 68, 0.15) 0%, rgba(220, 38, 38, 0.25) 100%);
        border: 2px solid #ef4444;
        color: #f87171;
    }
    .verdict-title {
        font-size: 22px;
        font-weight: 800;
        letter-spacing: 0.5px;
    }
    .verdict-desc {
        font-size: 13px;
        opacity: 0.9;
        margin-top: 4px;
    }
    
    /* Metric Glass Cards */
    .metric-card {
        background: #1e293b;
        border: 1px solid #334155;
        border-radius: 10px;
        padding: 16px;
        text-align: center;
        box-shadow: 0 2px 10px rgba(0, 0, 0, 0.2);
    }
    .metric-label {
        font-size: 12px;
        text-transform: uppercase;
        color: #94a3b8;
        font-weight: 600;
        letter-spacing: 0.5px;
    }
    .metric-value {
        font-size: 26px;
        font-weight: 800;
        margin: 6px 0;
        color: #f8fafc;
    }
    
    /* Status Badges */
    .badge {
        display: inline-block;
        padding: 4px 10px;
        border-radius: 6px;
        font-size: 12px;
        font-weight: 700;
        text-transform: uppercase;
    }
    .badge-pass { background-color: rgba(16, 185, 129, 0.2); color: #34d399; border: 1px solid #10b981; }
    .badge-fail { background-color: rgba(239, 68, 68, 0.2); color: #f87171; border: 1px solid #ef4444; }
    .badge-warn { background-color: rgba(245, 158, 11, 0.2); color: #fbbf24; border: 1px solid #f59e0b; }
    
    /* Tab Styling */
    .stTabs [data-baseweb="tab-list"] {
        gap: 8px;
        background-color: #0f172a;
        padding: 6px;
        border-radius: 8px;
        border: 1px solid #1e293b;
    }
    .stTabs [data-baseweb="tab"] {
        border-radius: 6px;
        color: #94a3b8;
        font-weight: 600;
    }
    .stTabs [aria-selected="true"] {
        background-color: #1e293b !important;
        color: #38bdf8 !important;
    }
</style>
""", unsafe_allow_html=True)

# Sidebar Header & Controls
with st.sidebar:
    st.image("https://img.icons8.com/shield-with-a-check-mark", width=60)
    st.title("Cyber Threat Lab")
    st.caption("Multi-Vector Email Forensic Engine v1.0")
    st.markdown("---")
    
    st.subheader("📥 Input Source")
    input_mode = st.radio("Choose Input Method", ["Upload .eml File", "Paste Raw Source", "Demo Sample Email"])
    
    raw_text = None
    
    if input_mode == "Upload .eml File":
        uploaded_file = st.file_uploader("Select an .eml or .txt email file", type=["eml", "txt", "msg"])
        if uploaded_file is not None:
            raw_text = uploaded_file.read().decode(errors="ignore")
            st.success(f"Loaded {uploaded_file.name} ({len(raw_text)} bytes)")
            
    elif input_mode == "Paste Raw Source":
        pasted = st.text_area("Paste raw email text (headers + body):", height=220, placeholder="Received: from ...\nFrom: ...\nSubject: ...")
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
            
    st.markdown("---")
    st.markdown("""
    **Engine Pipeline Vectors:**
    - 🔍 Header & Hop Forensics
    - 🛡️ SPF / DMARC / DKIM Checks
    - 🤖 TF-IDF Phishing Classifier
    - 🌐 WHOIS Domain Age Intel
    - 🌍 IP Geolocation Mapping
    """)
    st.caption("SIH26106 Cybersecurity Starter Core")

# Main Header Banner
st.markdown("""
<div class="cyber-header">
    <div class="cyber-title">
        <span>🛡️</span> EMAIL THREAT DETECTION & FORENSIC INTELLIGENCE
    </div>
    <div class="cyber-subtitle">
        Real-time multi-vector email authentication, header hop tracing, domain intelligence, and NLP phishing classification.
    </div>
</div>
""", unsafe_allow_html=True)

# Trigger Analysis Action
analyze_button = st.button("🚀 Analyze Email Threat", type="primary", use_container_width=True)

if raw_text or analyze_button:
    if raw_text is None:
        st.warning("Please upload an .eml file or select demo mode from the sidebar.")
    else:
        with st.spinner("Running multi-vector forensic pipeline..."):
            result = analyze_email(raw_text)
            
        score = result.get("fraud_score", 0.0)
        nlp_score = result.get("nlp_phishing_probability", 0.0)
        auth = result.get("auth", {})
        domain = result.get("domain", {})
        geo = result.get("geo", {})
        header = result.get("header", {})
        
        # Determine Threat Classification Verdict
        if score >= 0.65:
            verdict_class = "verdict-high-risk"
            verdict_label = "🔴 HIGH RISK / PHISHING DETECTED"
            verdict_desc = "CRITICAL THREAT: Multiple high-confidence risk indicators detected (e.g. failed authentication, suspicious body phrasing, or new domain)."
            status_tag = "HIGH RISK"
        elif score >= 0.35:
            verdict_class = "verdict-suspicious"
            verdict_label = "🟠 SUSPICIOUS / ELEVATED RISK"
            verdict_desc = "ELEVATED ANOMALY: Moderate risk signals detected. Verify sender identity before opening attachments or clicking links."
            status_tag = "SUSPICIOUS"
        else:
            verdict_class = "verdict-safe"
            verdict_label = "🟢 SAFE / LOW RISK"
            verdict_desc = "LOW RISK: Email passed authentication and text classification checks without major threat flags."
            status_tag = "SAFE"

        # Render Threat Verdict Banner
        st.markdown(f"""
        <div class="verdict-banner {verdict_class}">
            <div>
                <div class="verdict-title">{verdict_label}</div>
                <div class="verdict-desc">{verdict_desc}</div>
            </div>
            <div style="font-size: 28px; font-weight: 900;">{score:.2f} / 1.00</div>
        </div>
        """, unsafe_allow_html=True)

        # Top Metric Cards Grid
        m1, m2, m3, m4 = st.columns(4)
        
        with m1:
            st.markdown(f"""
            <div class="metric-card">
                <div class="metric-label">Fraud Risk Score</div>
                <div class="metric-value" style="color: {'#f87171' if score>=0.65 else '#fbbf24' if score>=0.35 else '#34d399'};">{score:.2f}</div>
                <div style="font-size:11px; color:#94a3b8;">0 = Safe | 1 = High Threat</div>
            </div>
            """, unsafe_allow_html=True)
            
        with m2:
            st.markdown(f"""
            <div class="metric-card">
                <div class="metric-label">NLP Phishing Prob</div>
                <div class="metric-value" style="color: {'#f87171' if nlp_score>=0.6 else '#34d399'};">{nlp_score*100:.1f}%</div>
                <div style="font-size:11px; color:#94a3b8;">Text Intent Classifier</div>
            </div>
            """, unsafe_allow_html=True)
            
        with m3:
            auth_score = auth.get("auth_health_score", 0.0)
            st.markdown(f"""
            <div class="metric-card">
                <div class="metric-label">Auth Health Score</div>
                <div class="metric-value" style="color: {'#34d399' if auth_score>=0.7 else '#fbbf24' if auth_score>=0.3 else '#f87171'};">{auth_score*100:.0f}%</div>
                <div style="font-size:11px; color:#94a3b8;">SPF + DMARC + DKIM</div>
            </div>
            """, unsafe_allow_html=True)
            
        with m4:
            origin_location = f"{geo.get('city')}, {geo.get('country')}" if geo and geo.get('city') else (header.get("origin_ip_guess") or "Unknown")
            st.markdown(f"""
            <div class="metric-card">
                <div class="metric-label">Traced Origin</div>
                <div class="metric-value" style="font-size: 18px; line-height: 1.5; color: #38bdf8;">{origin_location}</div>
                <div style="font-size:11px; color:#94a3b8;">Origin IP Geolocation</div>
            </div>
            """, unsafe_allow_html=True)

        st.markdown("<br>", unsafe_allow_html=True)

        # Tabbed Forensic Suite
        tab_summary, tab_auth, tab_nlp, tab_geo, tab_raw = st.tabs([
            "📊 Threat Summary",
            "🔐 Auth & Domain Intel",
            "🤖 NLP Phishing Analysis",
            "🌍 Origin Geolocation Map",
            "🔬 Header Forensics & Raw Data"
        ])

        with tab_summary:
            c1, c2 = st.columns([1, 1])
            with c1:
                st.subheader("Risk Weight Breakdown")
                st.progress(score)
                
                st.markdown("##### Threat Component Indicators:")
                
                # Component 1: Auth
                auth_comp = (1 - auth.get("auth_health_score", 0.0)) * 0.30
                st.write(f"- **Authentication Risk Component (30% weight)**: `{auth_comp:.3f}`")
                
                # Component 2: NLP
                nlp_comp = nlp_score * 0.35
                st.write(f"- **NLP Phishing Risk Component (35% weight)**: `{nlp_comp:.3f}`")
                
                # Component 3: Domain Age
                dom_comp = 0.20 if domain.get("is_new_domain") else 0.0
                st.write(f"- **Domain Age Risk Component (20% weight)**: `{dom_comp:.3f}`")
                
                # Component 4: Geolocation
                geo_comp = 0.5 * 0.15 if geo is None else 0.0
                st.write(f"- **Geolocation Penalty Component (15% weight)**: `{geo_comp:.3f}`")

            with c2:
                st.subheader("Recommended Actions")
                if score >= 0.65:
                    st.error("⚠️ **CRITICAL WARNING**: Do not open links, download attachments, or reply to this message.")
                    st.markdown("""
                    - **Quarantine Email**: Isolate message from inbox immediately.
                    - **Block Domain**: Add sender domain to organization firewall blacklist.
                    - **Notify SOC**: Alert Security Operations Team of potential targeted phishing attempt.
                    """)
                elif score >= 0.35:
                    st.warning("⚡ **ELEVATED CAUTION**: Verify sender details out-of-band before taking action.")
                    st.markdown("""
                    - **Verify Sender**: Check if From address matches Reply-To address.
                    - **Inspect Links**: Hover over URLs without clicking to verify actual destination domains.
                    """)
                else:
                    st.success("✅ **SAFE**: No anomalous threat markers detected.")
                    st.markdown("""
                    - Email passed SPF, DMARC, and DKIM presence validation.
                    - Text body exhibits standard non-malicious language patterns.
                    """)

        with tab_auth:
            col_a, col_b = st.columns(2)
            
            with col_a:
                st.subheader("Authentication Protocols")
                
                # SPF Status
                spf_info = auth.get("spf", {})
                spf_badge = '<span class="badge badge-pass">PASS</span>' if spf_info.get("present") else '<span class="badge badge-fail">FAIL / MISSING</span>'
                st.markdown(f"**SPF Record**: {spf_badge}", unsafe_allow_html=True)
                if spf_info.get("record"):
                    st.code(spf_info["record"], language="dns")
                else:
                    st.caption("No valid SPF (v=spf1) TXT record found on domain.")
                    
                st.markdown("---")
                
                # DMARC Status
                dmarc_info = auth.get("dmarc", {})
                dmarc_policy = dmarc_info.get("policy", "None")
                dmarc_badge = '<span class="badge badge-pass">ENFORCED</span>' if dmarc_info.get("present") and dmarc_policy in ("quarantine", "reject") else ('<span class="badge badge-warn">NONE</span>' if dmarc_info.get("present") else '<span class="badge badge-fail">FAIL / MISSING</span>')
                st.markdown(f"**DMARC Policy**: {dmarc_badge}", unsafe_allow_html=True)
                if dmarc_info.get("record"):
                    st.code(dmarc_info["record"], language="dns")
                else:
                    st.caption("No valid DMARC (v=dmarc1) record found on _dmarc.<domain>.")
                    
                st.markdown("---")
                
                # DKIM Header Status
                dkim_info = auth.get("dkim", {})
                dkim_badge = '<span class="badge badge-pass">HEADER PRESENT</span>' if dkim_info.get("present") else '<span class="badge badge-fail">HEADER MISSING</span>'
                st.markdown(f"**DKIM Signature**: {dkim_badge}", unsafe_allow_html=True)
                if dkim_info.get("present"):
                    st.write(f"- Selector: `{dkim_info.get('selector')}`")
                    st.write(f"- Claimed Domain: `{dkim_info.get('domain')}`")

            with col_b:
                st.subheader("WHOIS Domain Intelligence")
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

        with tab_nlp:
            st.subheader("Text Classification Intelligence")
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

        with tab_geo:
            st.subheader("Traced Origin & Network Intelligence")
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
                        icon=folium.Icon(color="red" if score>=0.5 else "blue", icon="warning-sign" if score>=0.5 else "info-sign")
                    ).add_to(m)
                    st_folium(m, width="100%", height=350)
            else:
                st.warning("Unable to resolve origin IP geolocation. The email may have originated from internal private relays (10.x.x.x, 192.168.x.x).")

        with tab_raw:
            st.subheader("Header Forensic Analysis")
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
            st.subheader("Complete JSON Audit Report")
            st.json(result)

else:
    # Empty State Display
    st.info("👈 Upload an .eml file or select 'Demo Sample Email' from the sidebar, then click 'Analyze Email Threat'.")

