FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py config.py db.py mail_otp.py account_mail.py totp.py ./
# Theme only; never copy secrets.toml into the image
COPY .streamlit/config.toml ./.streamlit/config.toml
EXPOSE 8000
CMD ["streamlit", "run", "app.py", "--server.port=8000", "--server.address=0.0.0.0", "--browser.gatherUsageStats=false"]
