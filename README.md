# ChainVul

ChainVul is a root-cause-chain-based vulnerability benchmark consisting of both a dataset and an evaluation framework. This repository provides:

- The ChainVul dataset (located at `dataset/ChainVul.json`)
- The evaluation framework (run with `python main.py evaluate ...`)
- The dataset construction pipeline (run with `python main.py build ...`)

## Environment Preparation

### 1. Runtime Environment

Install Python and the required dependencies:

```bash
# Install Python 3.11.14 first
pip install -r requirements.txt
```

Install Docker and pull the required images:

```bash
# Install Docker first
docker pull browserless/chrome:latest
docker pull ghcr.io/joernio/joern@sha256:3faeee8208493083a3c485ca647e842a59e2313dca0185ee313be71eb2d2a344
```

### 2. Configuration

We use both a dotenv file (`.env`) and a Python file (`common.py`) for configuration management.

First, create a file named `.env` in the project root directory with the following content:

```bash
# [GitHub Token]
# Used to fetch commit / issue / PR data from GitHub with a higher rate limit.
GITHUB_TOKEN=ghp_xxxx

# [LLM Access Points]
# Fill in your API keys below.
OPENAI_BASE_URL=https://api.openai.com
OPENAI_API_KEY=sk-xxxxxxxxxxxxxxxxxxxxxxxxx
DEEPSEEK_BASE_URL=https://api.deepseek.com
DEEPSEEK_API_KEY=sk-xxxxxxxxxxxxxxxxxxxxxxxxx
QWEN_BASE_URL=https://dashscope.aliyuncs.com/compatible-mode/v1
QWEN_API_KEY=sk-xxxxxxxxxxxxxxxxxxxxxxxxx
# (Add more entries if needed...)

# [Browser Proxy]
# Optional: proxy used by the browser when crawling vulnerability reference pages.
# PROXY_ENDPOINT=http://hostname:port
```

Next, configure `common.py`:

- `EVALUATED_SYSTEMS`: The systems to be evaluated. You may ignore this if you are only constructing a dataset.
- `n_threads`: The number of threads to run in parallel.
- `SERVICE_MODELS`: The models used for related services.

### 3. Repository Preparation

Before constructing a dataset or evaluating a vulnerability detection system, you need to prepare the required data. Most of this data consists of repositories containing vulnerabilities. This preparation only needs to be done once.

You can choose either of the following methods.

#### 3.1 Load a Prebuilt Dataset

You can load an existing dataset, and the script will automatically clone all repositories required by that dataset.

For example, the ChainVul dataset is provided at `dataset/ChainVul.json`.

```bash
python prepare.py load /path/to/dataset.json
```

#### 3.2 Prepare for Dataset Construction

To construct a dataset, you need to provide a list of vulnerability basics. Each CVE entry should include:

- CVE ID
- The GitHub repository containing the vulnerability (`repo-owner` and `repo-name`)
- The fixing commit ID

Provide this list in a JSON file (as a list of 4-tuples), and the script will clone all repositories needed for dataset construction.

For example, we provide a list of all GitHub-hosted vulnerabilities in MegaVul at `dataset/MegaVul_vuln_basics_list.json`.

```bash
python prepare.py build /path/to/vuln_basics.json
```

## Dataset Construction

This section describes how to construct an RCC-based dataset. If you want to use a prebuilt dataset (e.g., the ChainVul dataset at `dataset/ChainVul.json`), you may skip this section.

### 1. Crawl Vulnerability References

We crawl the reference web pages listed in CVE records. If some pages fail to crawl, you may rerun this step multiple times.

First, download the CVE dump and extract it to `data/cvelistV5-main`:

```bash
wget https://github.com/CVEProject/cvelistV5/archive/refs/heads/main.zip
unzip main.zip
mkdir data
mv cvelistV5-main data/
```

Next, crawl the reference pages using headless browsers in Docker containers:

```bash
python get_ref.py
```

Then, summarize the crawled reference pages with an LLM:

```bash
python summary_ref_info.py
```

### 2. Construct the Dataset

Run the following command to construct the dataset. Make sure the configuration is properly set before running it.

```bash
python main.py construct
```

## Evaluation on LLMs and Agents

To evaluate LLMs and agents, make sure the configuration is properly set beforehand. The evaluated systems are specified in `common.py`.

```bash
python main.py evaluate
```
