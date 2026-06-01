# Rag Research Document

### This document will contain all the research done that needs to be done to understand how to build RAG pipelines and will be taken into account when we make architechture descisions for building the RAG pipeline

# What Is A RAG Pipeline
- RAG stands for Retrieval Augmented Generation
- the purpose of a RAG pipeline is to improve the text generation by providing extra/additional information that is specific to the models purpose.
- RAG is a technique where an LLM model fetches information from a knowledge set before it generates a response.
- this fetch/RETRIEVAL is what impacts the generation process.
- Traditional RAG is fast lookup process that gets done in a three step process
    - look up from knowledge base, retrieve relevant info, then generate the response.
### Agentic RAG
- Agentic RAG is slightly different from traditional rag.
- It acts in a more dynanic manner in comparison to Traditional RAG 
- Allows the ai agent to adapt and change over time depending on the situation
#### Main difference according to Nvidias website
- Traditional RAG is basic query, retrieve, generate. under the hood it is quicker than agentic rag
-  agentic rag works in a more dynamic manner, by performing agentic based queries
# How to build a RAG pipeline
- the main portion/work one does when building a rag pipleine is building what is called "the retrieval chain"
- the flow of a RAG pipeline is as follows prompt->embedding model->vectod DB search-> Reranking Model->LLM generates a response. according to NVIDIA technical blogs
- 


## Tech Stack We Will Use For RAG
- Embedding Model: captures text, and assigns numerical vectors to capture its semantic meaning. This is used to gather the relevant information for when quereies are made.

https://naman1011.medium.com/bge-m3-model-vs-openai-embeddings-e6d6cda27d0c

Sentence Bert is old and outdated
bge-m 3 is self hosted
open ai requires us to give altman our data which is disgusting, hes a horrible human

- Vector Store: the data base that stores the embeddings and is used to search for the embeddings
- Qdrant will be the best vector store to use with bge-m3, as it is the native choice to use with bge-m3, its the strongest and fastest choice, and is easier to use with BGE in comparison to FAISS and Chroma,
- from a business perspective running llama, using BGE for the embedded model, and using Qdrant for the vector store, this will save dev time, scale effectivley, and gives full ownership of the rag pipeline and software to us without worrying about token pricing models changing, or worry about openAI or anthropic viewing the api requests we send them. From a cyber secuirty purpose this is more secure too.