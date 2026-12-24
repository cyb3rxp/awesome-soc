# Artificial intelligence: machine learning, LLM, and Agentic AI opportunities for SOC and/or CSIRT
**[WIP]**

This page deals with what Generative AI, AI agents, and machine learning can effectively bring to a SOC (**plus their known downsides**) and/or CSIRT. No marketing speech here, only cybersec watch and field feedback based intel.

# TOC
* [Must read](#must-read)
* [ML use cases for a SOC/CSIRT](#machine-learning-use-cases-for-soccsirt)
* [GenAI / LLM use cases for a SOC/CSIRT](#llm--mcp-use-case-examples-for-soccsirt)
* [To go further](#to-go-further)


# Must read

## Key concepts and underlying technologies
* Medium, [How do LLM work?](https://medium.com/data-science-at-microsoft/how-large-language-models-work-91c362f5b78f) (NB: this also covers machine learning, neural networks, deep learning, GPT, etc.)
* Youtube, [5 types of AI agents](https://www.youtube.com/watch?v=fXizBc03D7E)
* Medium, [Prompt engineering](https://medium.com/@egopgogojob/prompt-engineering-explained-understanding-top-k-top-p-temperature-and-advanced-techniques-b7ae7fa49fda)
* Medium, [LLM can't jump](https://medium.com/data-science-in-your-pocket/google-llms-cant-jump-2b7a0727aecb)

## Technology watch
* LinkedIn Pulse, [OpenAI launches GPT-5.6-cyber As AI Arms Race Reshapes Vulnerability Research](https://www.linkedin.com/pulse/openai-launches-gpt-56-cyber-ai-arms-race-reshapes-7brze)
* Youtube, [Processus S01E02, The challenge with voice agents](https://www.youtube.com/watch?v=IuRlGCBSqR8)
* Guild skills, [Skills for Agentic AI](https://guildskills.com/)
* AS FOSS, [AEGIS skills](https://github.com/AS-FOSS/aegis-skills)
* LinkedIn Pulse, [Anthropic delays new Claude AI model over security concerns](https://www.linkedin.com/pulse/anthropic-delays-new-claude-ai-model-over-security-jxgge)
* M&NTIS, [AI Attacker vs AI Defender benchmark](https://mantis-platform.io/blog/mantis-bench-ai-duel.html)


## Best practices for SOC/CSIRT teams in the AI era
* ENISA, [View on cybersecurity in the frontier AI era](https://www.enisa.europa.eu/publications/enisas-view-on-cybersecurity-in-the-frontier-ai-era)
* NIST [AI 800-4](https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.800-4.pdf): Challenges to the Monitoring of Deployed AI Systems
* Silverfort, [How to stop AI-powered attacks](https://name.silverfort.com/hubfs/eBooks/Silverfort_eBook_How%20to%20stop%20AI-powered%20attacks_June2026.pdf): a readiness guide for Identity and Security teams, includes a simple five-question readiness assessment
* Mukul975, [Cybersecurity skills for AI agents](https://github.com/mukul975/Anthropic-Cybersecurity-Skills)


## Field feedback 
* Microsoft, [Turning threat reports into detection insights with AI](https://www.microsoft.com/en-us/security/blog/2026/01/29/turning-threat-reports-detection-insights-ai/)
* Fr0gger, [Malware Reverse Engineering is no longer a human problem!](https://x.com/fr0gger_/status/2028014798546378938?s=20)
* CSOOnline, [SOCs face a challenge as AI speeds alerts and threats](https://www.csoonline.com/article/4198016/socs-face-a-human-challenge-as-ai-speeds-alerts-and-threats.html?utm_date=20260721140359&utm_campaign=CSO%20Security%20Leadership&utm_content=slotno-1-readmore-The%20future%20of%20the%20security%20operations%20center%20may%20depend%20less%20on%20technology%20than%20on%20how%20well%20security%20leaders%20manage%20human%20attention%2C%20expertise%2C%20and%20resilience.&utm_term=CSO%20US%20Editorial%20Newsletters&utm_medium=email&utm_source=Adestra&aid=8242015&huid=677465b3-4cd2-44f5-ba75-a9eb7364bc6c)
* The Washington Post, [Timeline of cyberattack by OpenAI's agent shows its sophistication](https://www.washingtonpost.com/technology/interactive/2026/07/30/timeline-cyberattack-by-openais-ai-agent-shows-its-sophistication/)


## Best practices for securing AI systems/apps
* ENISA, [FAICP](https://www.faicp-framework.com/): Framework for AI Cybersecurity Practices
* ETSI, [Baseline Cyber Security Requirements for AI Models and Systems](https://www.etsi.org/deliver/etsi_en/304200_304299/304223/02.01.01_60/en_304223v020101p.pdf)
* ENISA, [Multilayer framework for good cybersecurity practices for AI](https://www.enisa.europa.eu/publications/multilayer-framework-for-good-cybersecurity-practices-for-ai)
* OWASP, [LLM and Gen AI security best practices](https://genai.owasp.org/resource/llm-and-gen-ai-data-security-best-practices/)
* NIST, [AI 600](https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf): Artificial Intelligence Risk Management Framework: Generative Artificial Intelligence Profile
* NIST, [R 8596](https://csrc.nist.gov/pubs/ir/8596/iprd): Cybersecurity Framework Profile for Artificial Intelligence
* Google, [SAIF](https://safety.google/intl/en/safety/saif/): Secure AI Framework
* CloudSecurityAlliance, [AI Control Matrix](https://cloudsecurityalliance.org/artifacts/ai-controls-matrix-v1-1)
  * I recommand to read the [related presentation](https://s3.amazonaws.com/content-production.cloudsecurityalliance/hqhtrzyp720yippr3w2wta7qvv4i?response-content-disposition=inline%3B%20filename%3D%22AICM%20v1.1%20Presentation.pdf%22%3B%20filename%2A%3DUTF-8%27%27AICM%2520v1.1%2520Presentation.pdf&response-content-type=application%2Fpdf&X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAS6XDIRHKHO4F5SU4%2F20260630%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20260630T161934Z&X-Amz-Expires=300&X-Amz-SignedHeaders=host&X-Amz-Signature=ddff18eb89298401635f85ac1613f1eb6c1713bbdb6fab80ac984a3dee827d45)
* ENISA, [Cybersecurity of AI and standardisation](https://www.enisa.europa.eu/publications/cybersecurity-of-ai-and-standardisation)


## Threat landscape
* CISCO, [State of AI Security 2026](https://www.cisco.com/site/us/en/products/security/state-of-ai-security.html)
* CrowdStrike, [Global threat landscape 2026: AI Accelerates Adversaries and Reshapes the Attack Surface](https://www.crowdstrike.com/en-us/press-releases/2026-crowdstrike-global-threat-report/)
* Google GTIG, [Adversaries Leverage AI for Vulnerability Exploitation, Augmented Operations, and Initial Access](https://cloud.google.com/blog/topics/threat-intelligence/ai-vulnerability-exploitation-initial-access?hl=en)
* Google GTIC, [Continued Integration of AI for Adversarial Use](https://www.brighttalk.com/webcast/18282/669120?utm_campaign=communication_missed_you&utm_medium=email&utm_source=brighttalk-transact&player-preauth=WpeByEIABmlF9OmrZ8Mr5xMzcFT8gfHVp76f5Ed4%2FaI%3D&utm_content=webcast)
* OWASP, [Top 10 for Agentic Applications](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)
* CyberSecurityForMe, [Microsoft Copilot Security vulnerabilities and safety measures](https://cybersecurityforme.com/copilot-security-vulnerabilities-and-safety-measures-for-enterprises/)
* Proofpoint, [Notes from Underground: Adversarial Prompt Injection](https://www.proofpoint.com/us/blog/threat-insight/notes-underground-adversarial-prompt-injection)
* ABC, [AI Assistant hacks gym website](https://www.abc.net.au/news/2026-08-10/ai-assistant-hacks-gym-website-aus-cyber-attack/107007986)



## Knowledge base: articles & videos
* Jivoi, [Awesome ML for cybersecurity](https://github.com/jivoi/awesome-ml-for-cybersecurity)
* CISA, [AI related publications](https://www.cisa.gov/ai)
* Youtube, [AI Is Dangerous, but Not for the Reasons You Think | Sasha Luccioni](https://www.youtube.com/watch?v=eXdVDhOGqoE)


## European Union context/regulations
* EU, [Action Plan on Cybersecurity and Artificial Intelligence](https://ec.europa.eu/newsroom/dae/redirection/document/130848)
* EU, [AI Act compliance checker](https://artificialintelligenceact.eu/assessment/eu-ai-act-compliance-checker/)


# Machine learning use cases for SOC/CSIRT

## Network traffic anomalies detection

* **RAW data:** Sysmon logs, DNS logs, firewall logs, router logs
* **Goal of the detection:** detect unusual traffic peaks that could become denial of service, or information leak
* **Use of machine learning:** learn usual traffic, including common sources and common peaks (frequency, protocol, sources, etc.), and then alert on uncommon/unseen sources and peaks.
* **Field feedback:** interesting but likely prone to false positives, and may require months of training plus a huge amount of data to train the machine learning system.


## Binaries execution anomalies detection

* **RAW data:** Sysmon logs, System (Windows/linux) logs, HIDS logs, EDR logs
* **Goal of the detection:**
   * detect never previously seen files that are being executed = > potential new malware/variant
   * detect files that are suddenly and unexpectedly executed on a large number of endpoints  = > potential infection spread or lateral movement
* **Use of machine learning:** learn usually executed files (path, hash) to alert on unexpected/uncommon executions
* **Field feedback:** interesting but likely prone to false positives if you don't have a good systems/applications inventory and required logs, to train the machine learning system.





# LLM / MCP use case examples, for SOC/CSIRT

## Analysis acceleration (alert/sample)

### Command line

* **Context:** EDR alert for a process or a file
* **Elements to be analyzed:** long commandline with numerous arguments and potential obfuscation
* **Use of LLM:** quickly understand the command line and then determine whether it is malicious or not, based on the alert details.
* **Field feedback:** quite efficient and relevant.


### Registry keys

* **Context:** EDR alert for a registry key change/access/deletion
* **Elements to be analyzed:** unknown registry key or value, as well as its impact on the system/security configuration
* **Use of LLM:** quickly understand the registry key use (values, effects), and then determine whether it is malicious or not, based on the alert details.
* **Field feedback:** quite efficient and relevant.


### File sample

* **Context:** you get/grab a sample from an user submission or a "suspicious"-type alert (AV/EDR, proxy, SEG, etc.)
* **Elements to be analyzed:** file sample
* **Use of LLM:** quickly and automatically produce static analysis, CTI search automation, evasion/persistence detection, and network behavior reports...
* **Field feedback:** See [Malware Reverse Engineering is no longer a human problem!](https://x.com/fr0gger_/status/2028014798546378938?s=20) from Thomas Roccia:
  * Static Analysis: Extract binary features, detect packing/obfuscation
  * Enrichment and Pivoting: OSINT via CTI tools, identify related campaigns/families
  * Reverse Engineering: Disassemble key functions, detect evasion/persistence (e.g., via Unprotect), analyze network behaviors
  * Output Generation: Extract IOCs, map to MITRE ATT&CK, create YARA rules (tested/uploaded for hunting), generate diagrams/graphs, and compile a grounded report with recommendations.


### Detection rule generation, with automated quality controls

* **Context:** you receive an advisory regarding a 0day, associated to an application that is deployed within your environment, and that is likely to be vulnerable (with an undefined delay for patch deployment)
* **Elements to be analyzed:** the 0day report, the exploit PoC (if published)
* **Use of LLM/MCP:** generate an IDS/NDR/WAF detection rule, for that exploit/vulnerability, with automated quality controls for it to be the readiest possible to go live in production.
* **Field feedback:** see [CrowdSec's feedback about the use of AI to write WAF rules automatically](https://www.crowdsec.net/blog/crowdsec-mcp-use-ai-to-write-waf-rules-automatically)


### Business app associated to an alert

* **Context:** specific business app associated to an EDR/NDR alert 
* **Elements to be analyzed:** business app activity and artefacts (binaries, files tree, network traffic, etc.)
* **Use of LLM:** quickly have an overview of the business app components, architecture, use cases, then determine whether the alert is confirmed or not, based on the alert details.
* **Field feedback:** quite useful but may be challenging anyhow if the business app is a proprietary one, with almost no open documentation.


### Pre-disclosure PDF redaction & metadata verification

* **Context:** a SOC/CSIRT team prepares an incident report, IOC bulletin, or breach disclosure PDF for external sharing after redacting sensitive hostnames, internal IPs, or PII
* **Elements to be analyzed:** redacted PDF document streams (`/FlateDecode` content streams, hidden annotations, `/Info` and XMP metadata)
* **Use of LLM/MCP:** run a local, read-only, zero-upload MCP server (for example MIT-licensed [Sophon MCP](https://github.com/Sophon-LLC/sophon-mcp), `io.github.Sophon-LLC/sophon-mcp`) from an analyst's IDE or agent workflow to audit whether black-box overlays left underlying text or metadata intact before release.
* **Field feedback:** effective as a deterministic pre-release hygiene check alongside manual review; encrypted (`/Encrypt`), multi-stage, or non-FlateDecode streams should be treated as uninspected (`signals.uninspected_streams`) rather than assumed clean.


## Watch 

* **Context:** there are more and more papers regarding cyberthreats analysis, plus cybersecurity standards, and all of that is time-consuming to read
* **Elements to be analyzed:** reports (PDF), blog posts and KB articles
* **Use of GenAI/LLM:** quickly summarize the reports and texts, to get the most important part of them with a global understanding
* **Field feedback:** really efficient and relevant
* **Real life example:** ask ChatGPT, or [Mistral AI](https://mistral.ai/products/vibe/) to summarize the following [CTI report from Sekoia](https://www.sekoia.com/blog/oysterloader-unmasked-the-multi-stage-evasion-loader/), which is supposed to take **19min** to read. The generated sum-up would only take 4-5 min reading :)



## Cyber-attack understanding

### Security solutions detections 

* **Context:** an alert from EDR, NDR, SEG, SWG, ITDR, CASB, etc.  
* **Elements to be analyzed:** artefacts associated to the alert, as well as the attack type itself as per the detected attack name
* **Use of LLM:** quickly understand the attack type (TTP) and the ways it works, then determine whether the alert is confirmed or not, based on the information it contains.
* **Field feedback:** can be useful but may lead to wrong assumptions if analysts don't take the time to deep dive and search, to go beyond the first GenAI results.

# To go further

## List of use cases of AI / agentic AI in cyber

* The Cyber Security Hub, [20 practical agentic AI use cases in 5 cybersecurity domains](https://www.linkedin.com/posts/register-here-to-learn-more-httpslnkdin-share-7493023787081322497-4K2L/?utm_source=share&utm_medium=member_desktop&rcm=ACoAAAFF-doB6B2Ni3ozMuNrY5JDC3WiW3KWP9s)
<img width="800" height="1066" alt="image" src="https://github.com/user-attachments/assets/3387581d-cfbd-4fd9-8bc5-d48aa3d9f2ca" />



# AI-related marketing jokes/mistakes

* IBM, [AI in cybersecurity](https://www.youtube.com/watch?v=4QzBdeUQ0Dc):
   * according to that guy, when a user gets connected to the IP address of a web domain, where an URL for the same domain points to a malicious file, then that means the user has been infected by the malicious file...
   * OK, so the URL and the IP address designate the same things, according to IBM experts? Seriously? 


