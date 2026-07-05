import re
import streamlit as st
import requests

st.set_page_config(page_title="Sigma Rule Agent", page_icon="🛡️", layout="wide")

OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL_NAME = "llama3.1:8b"


def is_attack_id(text):
    return bool(re.fullmatch(r"T\d{4}(?:\.\d{3})?", text.strip(), re.IGNORECASE))


def extract_yaml_block(text):
    if not text:
        return ""

    match = re.search(r"```(?:yaml|yml)?\n(.*?)```", text, re.DOTALL | re.IGNORECASE)
    if match:
        return match.group(1).strip()

    return text.strip()


def clean_ollama_output(text):
    if not text:
        return ""

    cleaned = text.strip()
    cleaned = extract_yaml_block(cleaned)
    cleaned = re.sub(r"^Here is the Sigma detection rule in valid YAML format:\s*", "", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"^Based on the user input.*?valid YAML format\.\s*", "", cleaned, flags=re.IGNORECASE | re.DOTALL)
    cleaned = cleaned.strip()

    return cleaned


def build_prompt(user_input):
    if is_attack_id(user_input):
        return f"""
You are a cybersecurity detection engineering assistant.

The user provided a MITRE ATT&CK technique ID: {user_input}

Generate a Sigma detection rule in valid YAML format.

Strict rules:
- Return only Sigma YAML
- Do not include markdown code fences
- Do not include explanations before or after the YAML
- Keep the rule aligned to the provided ATT&CK technique ID
- For T1059.001, focus on PowerShell execution
- The rule must include: title, id, status, logsource, detection, falsepositives, level
- Put selection inside detection
- Put condition inside detection
- Use realistic Windows process creation fields where appropriate
"""
    else:
        return f"""
You are a cybersecurity detection engineering assistant.

The user provided this threat description:
{user_input}

Generate a Sigma detection rule in valid YAML format.

Strict rules:
- Return only Sigma YAML
- Do not include markdown code fences
- Do not include explanations before or after the YAML
- Keep the rule aligned to the user description
- The rule must include: title, id, status, logsource, detection, falsepositives, level
- Put selection inside detection
- Put condition inside detection
- Use realistic Windows process creation fields where appropriate
"""


def build_correction_prompt(user_input, bad_output):
    return f"""
You previously generated a Sigma rule that was not well aligned to the input.

User input:
{user_input}

Previous output:
{bad_output}

Correct it now.

Strict rules:
- Return only Sigma YAML
- Do not include markdown code fences
- Do not include explanations
- Keep the rule tightly aligned to the input
- If the input is T1059.001, the rule must clearly focus on PowerShell execution
- Include: title, id, status, logsource, detection, falsepositives, level
- Put selection inside detection
- Put condition inside detection
- Use realistic Windows process creation fields
"""


def call_ollama(prompt):
    payload = {
        "model": MODEL_NAME,
        "prompt": prompt,
        "stream": False
    }

    response = requests.post(OLLAMA_URL, json=payload, timeout=45)
    response.raise_for_status()
    data = response.json()
    raw_output = data.get("response", "").strip()

    extracted_output = extract_yaml_block(raw_output)
    cleaned_output = clean_ollama_output(raw_output)

    if extracted_output != raw_output.strip():
        return cleaned_output, "Ollama (extracted)"
    return cleaned_output, "Ollama (cleaned)"


def is_obviously_misaligned(user_input, sigma_rule):
    text = user_input.lower()
    rule = sigma_rule.lower()

    if is_attack_id(user_input):
        if text == "t1059.001":
            if "powershell" not in rule:
                return True

    if "powershell" in text and "powershell" not in rule:
        return True

    if "rundll32" in text and "rundll32" not in rule:
        return True

    return False


def generate_sigma_rule(user_input):
    text = user_input.lower()

    try:
        first_prompt = build_prompt(user_input)
        sigma_rule, mode = call_ollama(first_prompt)

        if is_obviously_misaligned(user_input, sigma_rule):
            correction_prompt = build_correction_prompt(user_input, sigma_rule)
            corrected_rule, corrected_mode = call_ollama(correction_prompt)

            if not is_obviously_misaligned(user_input, corrected_rule):
                return corrected_rule, corrected_mode + " + self-corrected"

        if not is_obviously_misaligned(user_input, sigma_rule):
            return sigma_rule, mode

    except Exception:
        pass

    if "powershell" in text or "t1059.001" in text:
        fallback_rule = """title: Suspicious PowerShell Execution
id: 11111111-1111-1111-1111-111111111111
status: experimental
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    EventID: 4688
    Image|endswith:
      - '\\powershell.exe'
  condition: selection
falsepositives:
  - Administrative use of PowerShell
level: medium"""
    elif "rundll32" in text:
        fallback_rule = """title: Suspicious Rundll32 Execution
id: 22222222-2222-2222-2222-222222222222
status: experimental
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    EventID: 4688
    Image|endswith:
      - '\\rundll32.exe'
  condition: selection
falsepositives:
  - Legitimate rundll32 activity
level: medium"""
    else:
        fallback_rule = """title: Suspicious Process Creation
id: 33333333-3333-3333-3333-333333333333
status: experimental
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    EventID: 4688
  condition: selection
falsepositives:
  - Legitimate administrative activity
level: low"""

    return fallback_rule, "Fallback"


def explain_rule(user_input, sigma_rule):
    text = user_input.lower()
    rule_text = sigma_rule.lower()

    if is_attack_id(user_input):
        return f"This rule was generated from the ATT&CK technique identifier '{user_input}'. The app also checks whether the output stays aligned to the requested technique before presenting the result."

    if "powershell" in text or "powershell" in rule_text:
        return "This rule focuses on suspicious PowerShell execution activity in Windows process creation logs. It is useful for detecting potentially malicious script-based execution."

    if "rundll32" in text or "rundll32" in rule_text:
        return "This rule focuses on suspicious rundll32.exe execution in Windows process creation logs. It can help highlight abuse of a legitimate Windows binary."

    return f"This rule was generated for the input: '{user_input}'. It focuses on suspicious Windows process creation activity based on the information provided."


def validate_sigma_rule(rule_text):
    errors = []

    required_top_level_fields = [
        "title:",
        "id:",
        "status:",
        "logsource:",
        "detection:",
        "falsepositives:",
        "level:"
    ]

    for field in required_top_level_fields:
        if field not in rule_text:
            errors.append(f"Missing required field: {field}")

    if "```" in rule_text:
        errors.append("Markdown code fences detected.")

    if "selection:" not in rule_text:
        errors.append("Missing selection block.")

    if "condition:" not in rule_text:
        errors.append("Missing condition field.")

    if "logsource:" in rule_text:
        if "product:" not in rule_text and "category:" not in rule_text:
            errors.append("Logsource block appears incomplete.")

    if errors:
        return False, " | ".join(errors)

    return True, "Enhanced Sigma validation passed."


st.title("Sigma Rule Agent")
st.write("Generate Sigma detection rules from a threat description or ATT&CK technique ID.")

st.markdown("### Example inputs")
st.markdown("""
- Suspicious PowerShell execution  
- Encoded PowerShell command execution  
- T1059.001  
- Suspicious use of rundll32.exe  
- Unknown suspicious process  
""")

with st.form("input_form"):
    user_input = st.text_area("Enter threat description or ATT&CK technique ID", height=160)
    submitted = st.form_submit_button("Generate Sigma Rule")

if submitted:
    if user_input.strip():
        with st.spinner("Generating Sigma rule..."):
            sigma_rule, mode = generate_sigma_rule(user_input)

            with open("outputs/sample-rule.yaml", "w", encoding="utf-8") as f:
                f.write(sigma_rule)

            is_valid, validation_message = validate_sigma_rule(sigma_rule)

            st.success("Sigma rule ready.")
            st.info(f"Generation mode: {mode}")

            st.subheader("Generated Sigma Rule")
            st.code(sigma_rule, language="yaml")

            st.download_button(
                label="Download Sigma Rule",
                data=sigma_rule,
                file_name="sample-rule.yaml",
                mime="text/yaml"
            )

            st.subheader("Validation")
            if is_valid:
                st.success(validation_message)
            else:
                st.error(validation_message)

            st.subheader("Explanation")
            st.write(explain_rule(user_input, sigma_rule))
    else:
        st.error("Please enter a threat description or ATT&CK technique ID.")