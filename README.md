# ChainVul
ChainVul is a root-cause-chain-based vulnerability benchmark, which consists of a dataset and an evaluation framework. We provide the dataset, the evaluation framework, and the pipeline for dataset construction in this repository:
* The ChainVul dataset (at `dataset/ChainVul.json`).
* The evaluation framework (run with `python main.py evaluate ...`)
* The dataset construction pipeline (run with `python main.py build ...`)

## Environment Preparation

### 1. Runtime Environment
Install Python and all the required libraries.
```bash
# (install python 3.11.14 first)
pip install -r requirements.txt
```

Install Docker and pull images.
```bash
# (install Docker)
docker pull browserless/chrome:latest
docker pull ghcr.io/joernio/joern@sha256:3faeee8208493083a3c485ca647e842a59e2313dca0185ee313be71eb2d2a344
```

### 2. Configuration
We use a dotenv (`.env`) file and a python file (`common.py`) to manage the configurations.

First, please create a file named `.env` in the project directory. The file contains the following content:
```bash
# [GitHub Token]
# We use the GitHub token to fetch commit/issue/PR data from GitHub with a higher rate limit.
GITHUB_TOKEN=ghp_xxxx

# [LLM Access Points]
# Please fill in your API key.
OPENAI_BASE_URL=https://api.openai.com
OPENAI_API_KEY=sk-xxxxxxxxxxxxxxxxxxxxxxxxx
DEEPSEEK_BASE_URL=https://api.deepseek.com
DEEPSEEK_API_KEY=sk-xxxxxxxxxxxxxxxxxxxxxxxxx
QWEN_BASE_URL=https://dashscope.aliyuncs.com/compatible-mode/v1
QWEN_API_KEY=sk-xxxxxxxxxxxxxxxxxxxxxxxxx
# (Add more if needed...)

# [Browser Proxy]
# (optional) The proxy applied to the browser that crawls the reference info of vulnerabilities.
# PROXY_ENDPOINT=http://hostname:port
```

Next, please fill in the `common.py`.
* `EVALUATED_SYSTEMS`: The systems being evaluated. You can ignore this when purely constructing a dataset.
* `n_threads`: The number of threads run in parallel.
* `SERVICE_MODELS`: The model you want to do the services.


### 3. Repositories Preparation
Before constructing a dataset or evaluating a vulnerability detection system, you need to prepare the required data. The majority of the data is the repositories containing the vulnerabilities. The prepartion just need to be done once.

You can do this in either way.

#### 3.1 Load a constructed dataset
You can load a constructed dataset; the script will clone all the repositories needed by the dataset.
For example, our dataset ChainVul is provided at `dataset/ChainVul.json`.
```bash
python prepare.py load /path/to/dataset.json
```

#### 3.2 Get Prepared to construct a dataset
You need to provide a list of vulnerability basics to construct a dataset. The vulnerability basics of an CVE consists of:
* CVE ID
* The GitHub repository containing it (repo-owner and repo-name)
* The fixing commit ID

You provide the list of vulnerability basics in a JSON file (list of 4-tuples), then the script will clone all the repositories needed for the dataset construction.
For example, we provided a list containing all the GitHub-hosted vulnerabilities in MegaVul at `dataset/MegaVul_vuln_basics_list.json`.
```bash
python prepare.py build /path/to/vuln_basics.json
```

## Dataset Construction
This section introduces how to construct an RCC-based dataset. If you want to use a prebuilt dataset (e.g., our ChainVul provided at `dataset/ChainVul.json`), please skip this section.

### 1. Crawl Reference of Vulnerabilities
We crawl the reference web pages recorded in the CVE records. You may run this step multiple times if some records failed to be crawled.

First, download the CVE dump, and unpack it at `data/cvelistV5-main`.
```bash
wget https://github.com/CVEProject/cvelistV5/archive/refs/heads/main.zip
unzip main.zip
mkdir data
mv cvelistV5-main data/
```

Next, crawl the reference pages with headless browsers in Docker containers.
```bash
python get_ref.py
```

Then, summarize the reference pages with LLM.
```bash
python summary_ref_info.py
```


### 2. Construct the Dataset
Construct the dataset. Please make sure the config is properly set before running.
```bash
python main.py construct
```

## Evaluation on LLMs and Agents
Evaluate the LLMs and agents. Please make sure the config is properly set before running. The evaluated systems are set in `common.py`.
```bash
python main.py evaluate
```
