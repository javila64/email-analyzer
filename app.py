import streamlit as st
import re
import os
import requests
import google.generativeai as genai
from dotenv import load_dotenv
from email import policy
from email.parser import BytesParser

load_dotenv()

st.set_page_config(page_title="Email Threat Analyzer", layout="centered")

def get_ai_summary(context_data):
    gemini_key = os.getenv('GEMINI_API_KEY')
    if not gemini_key:
        st.error("GEMINI API KEY MISSING in .env file.")
        return

    genai.configure(api_key=gemini_key)
    
    try:
        model = genai.GenerativeModel('gemini-2.5-flash')
        prompt = f"""
        You are a cybersecurity expert analyzing an email for a non-technical user. 
        Based on the following technical extracted data, determine if the email is safe, suspicious, or malicious. 
        Explain your reasoning simply in 3 to 4 sentences.

        Technical Data:
        {context_data}
        """
        response = model.generate_content(prompt)
        st.subheader("AI Summary")
        st.info(response.text.strip())
    except Exception as e:
        st.error(f"AI Request Failed: {e}")

def check_ip_reputation(ip_address):
    if ip_address.startswith(('10.', '172.', '192.168.', '127.')):
        st.warning("API Check Skipped: Private IP address detected.")
        return "Private IP Address - No external threat intelligence available."

    api_key = os.getenv('ABUSEIPDB_API_KEY')
    if not api_key:
        st.error("ABUSEIPDB API KEY MISSING in .env file.")
        return "IP Reputation Check Failed - Missing API Key."

    url = 'https://api.abuseipdb.com/api/v2/check'
    querystring = {'ipAddress': ip_address, 'maxAgeInDays': '90'}
    headers = {'Accept': 'application/json', 'Key': api_key}

    try:
        response = requests.get(url, headers=headers, params=querystring)
        response.raise_for_status()
        data = response.json()['data']
        
        score = data['abuseConfidenceScore']
        usage_type = data.get('usageType', 'Unknown')
        isp = data.get('isp', 'Unknown')
        
        st.subheader("AbuseIPDB Threat Intelligence")
        col1, col2 = st.columns(2)
        col1.write(f"**IP Address:** {ip_address}")
        col1.write(f"**ISP:** {isp}")
        col2.write(f"**Usage Type:** {usage_type}")
        col2.metric("Confidence Score", f"{score}%", delta="High Risk" if score > 50 else "Low Risk", delta_color="inverse")
        
        return f"Originating IP ({ip_address}) belongs to {isp}. AbuseIPDB Confidence Score: {score}%."

    except requests.exceptions.RequestException as e:
        st.error(f"API Request Failed: {e}")
        return "IP Reputation Check Failed - Network Error."

def extract_ip(msg):
    received_headers = msg.get_all('Received')
    if not received_headers:
        st.write("**Target IP:** NOT FOUND")
        return None
        
    ip_pattern = re.compile(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b')
    originating_header = received_headers[-1]
    match = ip_pattern.search(originating_header)
    
    if match:
        ip_address = match.group()
        st.write(f"**Target IP:** `{ip_address}`")
        return ip_address
    else:
        st.write("**Target IP:** NOT FOUND")
        return None

def check_auth_results(msg):
    auth_header = msg.get('Authentication-Results', '')
    st.subheader("Security Protocol Check")
    
    if not auth_header:
        st.write("Authentication-Results: NOT FOUND")
        return "No email authentication protocols (SPF/DKIM/DMARC) found."

    protocols = ['spf', 'dkim', 'dmarc']
    auth_summary = []
    
    for proto in protocols:
        match = re.search(f'{proto}=(\\w+)', auth_header.lower())
        if match:
            result = match.group(1).upper()
            if result == "FAIL":
                st.error(f"{proto.upper()}: {result}")
            else:
                st.success(f"{proto.upper()}: {result}")
            auth_summary.append(f"{proto.upper()}: {result}")
        else:
            st.warning(f"{proto.upper()}: NOT FOUND")
            auth_summary.append(f"{proto.upper()}: NOT FOUND")
            
    return ", ".join(auth_summary)

def analyze_headers(file_bytes):
    ai_context = ""
    msg = BytesParser(policy=policy.default).parsebytes(file_bytes)

    st.subheader("Basic Header Analysis")
    
    subject = msg.get('subject', 'NOT FOUND')
    sender = msg.get('from', 'NOT FOUND')
    recipient = msg.get('to', 'NOT FOUND')
    return_path = msg.get('return-path', 'NOT FOUND')
    
    st.text(f"Subject:     {subject}\nFrom:        {sender}\nTo:          {recipient}\nDate:        {msg.get('date', 'NOT FOUND')}\nReturn-Path: {return_path}")
    
    ai_context += f"Claimed Sender: {sender}\nActual Return-Path: {return_path}\n"
    
    if msg['from'] and msg['return-path']:
        if msg['return-path'] not in msg['from']:
            st.warning(f"**ALERT: Possible Spoofing Detected!**\nThe 'From' address claims to be `{msg['from']}`, but the 'Return-Path' is `{msg['return-path']}`.")
            ai_context += "Spoofing Alert: The display sender does not match the return-path.\n"

    auth_data = check_auth_results(msg)
    ai_context += f"Authentication Results: {auth_data}\n"
    
    st.subheader("Sender IP Extraction")
    extracted_ip = extract_ip(msg)
    if extracted_ip:
        ip_data = check_ip_reputation(extracted_ip)
        ai_context += f"Threat Intel: {ip_data}\n"
        
    st.divider()
    get_ai_summary(ai_context)

# --- UI Layout ---
st.title("Email Threat Analyzer")
st.write("Upload a raw email header file to check for spoofing, extract the originating IP, and generate an AI-powered summary.")

# Expandable tutorial section for users
with st.expander("✉️ How to get an email file (.eml or .txt)"):
    st.markdown("""
    **From Gmail:**
    1. Open the suspicious email.
    2. Click the three dots (More) in the top right corner of the email.
    3. Select **Download message** to save it as an `.eml` file.
    
    **From Outlook:**
    1. Double-click the email to open it in a new window.
    2. Click **File** > **Save As** and save it as a `.txt` file.
    
    **From Apple Mail:**
    1. Select the email.
    2. Click **File** > **Save As** and choose "Raw Message Source" to save it.
    """)

uploaded_file = st.file_uploader("Upload email text file", type=['txt', 'eml'])

if uploaded_file is not None:
    file_bytes = uploaded_file.read()
    with st.spinner("Analyzing headers..."):
        analyze_headers(file_bytes)