FROM python:3.12-slim

WORKDIR /app

# libgomp1 provides OpenMP runtime required by XGBoost/LightGBM/scikit-learn
RUN apt-get update && apt-get install -y --no-install-recommends libgomp1 \
    && rm -rf /var/lib/apt/lists/*

COPY backend/requirements.txt ./backend/requirements.txt
RUN pip install --no-cache-dir -r backend/requirements.txt

COPY backend/app.py ./backend/app.py
COPY backend/models ./backend/models
COPY data/sample_inputs.csv ./data/sample_inputs.csv
COPY docs/IEEE_Research_Paper_Hamdan_Ali_233120.pdf ./docs/IEEE_Research_Paper_Hamdan_Ali_233120.pdf

ENV HOST=0.0.0.0
ENV PORT=5050
EXPOSE 5050

CMD ["python", "backend/app.py"]
