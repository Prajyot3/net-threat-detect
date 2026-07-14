# Use an official lightweight Python runtime as a parent image
FROM python:3.11-slim

# Set environment variables
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

# Set the working directory in the container
WORKDIR /app

# Install system dependencies (like tcpdump or libpcap if needed, though Scapy can parse offline PCAPs without them)
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

# Copy the requirements file into the container at /app
COPY requirements.txt /app/

# Install Python dependencies
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

# Copy the entire project folder into the container at /app
COPY . /app/

# Mandatory build step: run pytest unit tests.
# If any test fails, the image build will fail.
RUN python -m pytest tests/

# Expose port 8000 for the FastAPI dashboard
EXPOSE 8000

# Run the FastAPI server using uvicorn, binding to 0.0.0.0 to accept docker ingress traffic safely
CMD ["uvicorn", "src.dashboard.app:app", "--host", "0.0.0.0", "--port", "8000"]
