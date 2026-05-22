# General Notes 
AI Orchestrator (AIO) must retrieve relevant playbook sections via RAG (playbook is in the RAG pipeline).
AIO must break down queries and determine what to do/ 
- Minimally, AIO should ask another AI 
    - If the logs match any IoC pattern?
    - What should the recommended action be (by RAG referencing the playbook)? 

# What is an AIO? (IBM)
## Refs
[https://www.ibm.com/think/topics/ai-orchestration](https://www.ibm.com/think/topics/ai-orchestration)
## Notes
- The 3 items that AIO must accomplish integration, automation and management of AI (the article expands on each item).
- AI orchestration is the integration of AI agents with other models, tools and data sources to automate and manage larger AI systems.

# How Orchestrator Might Fit 
![alt text](https://cdn.prod.website-files.com/636e9a9a8d334e3450b08cc9/66ec7a2ce46888a5b8d4f50c_66ec79aece12f878f6eb35ab_Retrieval%2520Augmented%2520Generation.webp)