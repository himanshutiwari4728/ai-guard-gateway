FROM python:3.12-slim
WORKDIR /app
RUN pip install --no-cache-dir fastapi uvicorn transformers torch
ENV HF_HOME=/models
# Download the classifier at build time, because tests run without internet
RUN python -c "from transformers import pipeline; pipeline('text-classification', model='protectai/deberta-v3-base-prompt-injection-v2')"
COPY auth.py ai_guard_pipeline_v3.py attack_test_v3.py ./
RUN useradd -m tester
USER tester
CMD ["python", "attack_test_v3.py"]
