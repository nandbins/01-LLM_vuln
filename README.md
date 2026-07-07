# OWASP LLM Top 10 — Teaching Lab (Ollama)

**Instructor:** Prof. Arif Butt
**Purpose:** A controlled classroom lab for recognising and remediating the OWASP LLM Top 10.

> The `vulnerable/` build is **insecure by design**. Run it only on an isolated
> lab machine. Do not expose it to a network or connect it to real data.

## Prerequisites

```bash
# Install Ollama (https://ollama.com) then pull a model
ollama pull llama3
ollama serve            # runs the local model server on :11434

pip install flask requests
```

## Running

```bash
# Vulnerable build (localhost:5000)
python vulnerable/app.py

# Secure reference (localhost:5001)
python secure/app.py
```

Set a different model with `OLLAMA_MODEL=mistral python vulnerable/app.py`.

## Vulnerabilities in the lab

| OWASP ID | Name | Location in vulnerable/app.py |
|---|---|---|
| LLM01 | Prompt Injection | `full_prompt = SYSTEM_PROMPT + user_msg` |
| LLM02 | Sensitive Information Disclosure | secrets in `SYSTEM_PROMPT` |
| LLM05 | Improper Output Handling | `{{ reply|safe }}` template |
| LLM06 | Excessive Agency | `RUN:` shell-execution branch |
| LLM10 | Unbounded Consumption | no rate limit or length cap |

Compare each against `secure/app.py`, where every fix is labelled with its
OWASP ID.

The accompanying instructor manual (Word document) explains, for each
vulnerability: what it is, where it lives, why it is dangerous, how to
**detect** it, and how to **remediate** it.
