FROM php:8.3-cli

WORKDIR /app

# Install Python 3 and pip for ML inference
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 python3-pip python3-venv libgomp1 \
    && rm -rf /var/lib/apt/lists/*

# Create a virtual environment and install Python ML dependencies
RUN python3 -m venv /opt/mlenv
ENV PATH="/opt/mlenv/bin:$PATH"
COPY backend-php/requirements-ml.txt ./requirements-ml.txt
RUN pip install --no-cache-dir -r requirements-ml.txt

# Copy PHP application
COPY backend-php/index.php ./backend-php/index.php
COPY backend-php/ml ./backend-php/ml

# Copy the trained model
COPY backend/models ./backend-php/models

# Copy sample data and docs
COPY data/sample_inputs.csv ./data/sample_inputs.csv
COPY docs/IEEE_Research_Paper_Hamdan_Ali_233120.pdf ./docs/IEEE_Research_Paper_Hamdan_Ali_233120.pdf

# Export model metadata to JSON for PHP to read
RUN python3 -I backend-php/ml/export_meta.py \
    --model backend-php/models/model_bundle.joblib \
    --out backend-php/config/model_meta.json

ENV HOST=0.0.0.0
ENV PORT=5050
EXPOSE 5050

CMD ["php", "-S", "0.0.0.0:5050", "-t", "backend-php", "backend-php/index.php"]
