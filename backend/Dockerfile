FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends libgomp1 \
    && rm -rf /var/lib/apt/lists/*

COPY backend/requirements.txt ./backend/requirements.txt
RUN pip install --no-cache-dir -r backend/requirements.txt

COPY backend ./backend
COPY data/sample_inputs.csv ./data/sample_inputs.csv
COPY docs/IEEE_Research_Paper_Hamdan_Ali_233120.pdf ./docs/IEEE_Research_Paper_Hamdan_Ali_233120.pdf

WORKDIR /app/backend
EXPOSE 5050

CMD ["gunicorn", "--bind", "0.0.0.0:5050", "--workers", "1", "app:app"]
