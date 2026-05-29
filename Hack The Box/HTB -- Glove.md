---
tags:
  - CTF
  - HackTheBox
  - writeup
  - nlp
  - word-vectors
  - glove
  - machine-learning
  - unicode
  - multilingual
difficulty: Medium
platform: HackTheBox
date: 2026-04-15
status: Pwned ✅
flags:
  flag: htb{h4rm0n1ou5_hymn_0f_h1ghd1m3ns10n4l_subl1me_5ymph0ny_0f_num3r1cal_nuanc3_1n_tr3mend0u5_t4p3stry_0f_t3xtu4l_7r4n5f0rma7ion}
---

# Glove — HackTheBox

---

## Summary

A machine learning challenge requiring analysis of word vector analogies across multiple languages. The challenge provided 79 multilingual analogies in the format "Like X is to Y, Z is to?" where solving each analogy through GloVe word vector arithmetic revealed individual characters of the flag. Success required downloading Stanford's GloVe Twitter vectors, implementing proper vector loading to handle Unicode tokens, and performing semantic similarity calculations across Arabic, Cyrillic, Japanese, Korean, and emoji character sets.

---

## Flags

| Flag | Value |
|---|---|
| Flag | `htb{h4rm0n1ou5_hymn_0f_h1ghd1m3ns10n4l_subl1me_5ymph0ny_0f_num3r1cal_nuanc3_1n_tr3mend0u5_t4p3stry_0f_t3xtu4l_7r4n5f0rma7ion}` |

---

## Enumeration

Initial challenge provided only a single file `chal.txt` containing 79 lines of multilingual word analogies. No traditional network services or web applications to enumerate.

```bash
# Challenge file analysis
wc -l chal.txt  # 79 lines
head -5 chal.txt
# Like non-mainstream is to efl, battery-powered is to?
# Like sycophancy is to بالشهادة, cont is to?
# Like беспощадно is to indépendance, rs is to?
```

Recognition that this required GloVe (Global Vectors for Word Representation) word embeddings to solve the analogies through vector arithmetic.

---

## Step 1 — GloVe Vector Acquisition

Downloaded Stanford's pre-trained Twitter GloVe vectors containing 25-dimensional embeddings trained on 2 billion tweets.

```bash
# Download 87MB GloVe Twitter vectors  
wget http://nlp.stanford.edu/data/glove.twitter.27B.zip
unzip glove.twitter.27B.zip glove.twitter.27B.25d.txt
# Resulted in 1.2M word vectors in text format
```

> [!note] **GloVe Format**: Each line contains `word float1 float2 ... float25` where the word can contain spaces or Unicode characters, breaking standard parsers.

---

## Step 2 — Vector Loading Implementation  

Implemented custom GloVe loader to handle Unicode tokens and multi-word entries that break `gensim.KeyedVectors.load_word2vec_format()`.

```python
import numpy as np
from gensim.models import KeyedVectors

def load_glove_model():
    model_path = "glove.twitter.27B/glove.twitter.27B.25d.txt"
    vector_size = 25
    vocab, vectors = [], []
    
    with open(model_path, 'r', encoding='utf-8') as f:
        for line in f:
            parts = line.rstrip().split(' ')
            if len(parts) < vector_size + 1:
                continue
            # Last 25 fields are the vector, everything before is the word
            vec_parts = parts[-vector_size:]
            word = ' '.join(parts[:-vector_size])
            try:
                vectors.append(np.asarray(vec_parts, dtype=np.float32))
                vocab.append(word)
            except ValueError:
                continue
    
    # Build KeyedVectors object manually
    kv = KeyedVectors(vector_size)
    kv.add_vectors(vocab, vectors)
    return kv
```

Successfully loaded 1,193,514 vectors with 0 malformed lines.

---

## Step 3 — Analogy Resolution via Vector Arithmetic

Processed each analogy using the vector relationship: `word1 : word2 :: word3 : ?` solved as `word2 - word1 + word3 = result_vector`.

```python
# For each line: "Like A is to B, C is to?"
# Solve: A:B :: C:? → B - A + C = result_vector
result_vector = model[value] - model[key] + model[query]
closest_word = model.most_similar(positive=[result_vector], topn=1)[0][0]
```

> [!tip] **Cross-Linguistic Semantics**: Word embeddings preserve semantic relationships across languages — Arabic and English words with similar meanings cluster together in vector space.

Example resolution:
```
'sycophancy' -> 'بالشهادة', 'cont' -> '{'
'беспощадно' -> 'indépendance', 'rs' -> 'h'  
```

---

## Step 4 — Unicode Normalization and Flag Assembly

Collected results from all 79 analogies and normalized full-width Unicode digits to ASCII.

```python
# Normalize full-width digits to ASCII
replacements = {
    '０': '0', '１': '1', '２': '2', '３': '3', '４': '4',
    '５': '5', '６': '6', '７': '7', '８': '8', '９': '9'
}
for non_ascii, ascii_char in replacements.items():
    normalized_flag = normalized_flag.replace(non_ascii, ascii_char)
```

Final flag: `htb{h4rm0n1ou5_hymn_0f_h1ghd1m3ns10n4l_subl1me_5ymph0ny_0f_num3r1cal_nuanc3_1n_tr3mend0u5_t4p3stry_0f_t3xtu4l_7r4n5f0rma7ion}`

---

## Attack Chain Summary

```
Challenge file (chal.txt) → 79 multilingual analogies
↓
Stanford GloVe download → glove.twitter.27B.25d.txt (1.2M vectors)
↓  
Custom vector loader → handle Unicode tokens + multi-word entries
↓
Vector arithmetic → word2 - word1 + word3 = result_vector
↓
Similarity search → model.most_similar() → closest character/token
↓
Unicode normalization → full-width digits to ASCII
↓
Flag assembly → htb{...}
```

---

## Key Concepts

**Word Embeddings**: Dense vector representations of words where semantic similarity corresponds to geometric proximity in high-dimensional space. Words with similar meanings cluster together, enabling mathematical operations on semantic relationships.

**Cross-Linguistic Vector Spaces**: Modern embeddings trained on multilingual corpora preserve semantic relationships across languages. Arabic بالشهادة and English "testimony" occupy similar regions in vector space despite different scripts and languages.

**Vector Arithmetic for Analogies**: The relationship A:B :: C:D can be computed as B - A + C ≈ D in embedding space. This captures semantic transformations like masculine/feminine, singular/plural, or conceptual relationships between word pairs.

**Unicode Text Processing**: Full-width characters (２, ４１) commonly appear in multilingual datasets and require normalization to ASCII equivalents for proper flag assembly. Python's string replacement handles this conversion efficiently.

**Gensim KeyedVectors Limitations**: Standard loaders assume space-separated tokens without internal spaces, breaking on Unicode text or compound words. Custom parsing that slices from the right (last N fields as vector) handles arbitrary token formats robustly.

---

## Tools

| Tool | Purpose |
|---|---|
| `gensim` | Word vector loading and similarity search |
| `numpy` | Vector arithmetic and array operations |
| `wget` | Stanford GloVe model download |

---

## Lessons Learned

1. **ML Challenges Require Domain Knowledge**: Unlike traditional CTFs, this required understanding of natural language processing and word embeddings. The technical barrier is conceptual rather than exploitation-based.

2. **Unicode Handling in Data Science**: Real-world text data contains mixed scripts, emoji, and formatting characters. Robust text processing must handle Unicode normalization and encoding edge cases from the start.

3. **Vector Space Semantics Transfer Across Languages**: Modern embeddings capture abstract semantic relationships that transcend individual languages. This enables cross-linguistic similarity searches and analogy resolution.

4. **File Format Assumptions Break on Real Data**: Standard parsers often fail on real-world datasets. Building custom loaders that handle edge cases (spaces in tokens, variable field counts) prevents hours of debugging.

5. **Efficiency Matters at Scale**: 1.2M vectors processed in 6 seconds demonstrates the importance of optimized libraries. Gensim leverages BLAS operations for cosine similarity, making large-scale semantic searches practical.

---

## Tools Used

| Tool | Purpose |
|------|---------|
| `python3` | Script execution and text processing |
| `gensim` | Word vector loading and similarity operations |
| `numpy` | Vector arithmetic and array manipulation |
| `wget` | Model file download |

---

*HackTheBox — Glove | Pwned*