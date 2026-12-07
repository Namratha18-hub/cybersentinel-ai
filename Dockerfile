FROM node:20-slim AS web
WORKDIR /web
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM python:3.11-slim
RUN useradd -m -u 1000 user
USER user
ENV PATH="/home/user/.local/bin:$PATH" PYTHONUNBUFFERED=1 DATABASE_URL=sqlite:////tmp/cybersentinel.db
RUN mkdir -p /home/user/app
WORKDIR /home/user/app
COPY --chown=user requirements-deploy.txt ./
RUN pip install --no-cache-dir -r requirements-deploy.txt
COPY --chown=user backend ./backend
COPY --chown=user ml/url_text.py ./ml/url_text.py
COPY --chown=user deploy_assets/models ./ml/models
COPY --chown=user deploy_assets/processed ./data/processed
COPY --chown=user deploy_assets/raw ./data/raw
COPY --chown=user --from=web /web/dist ./frontend/dist
EXPOSE 7860
CMD ["python", "-m", "uvicorn", "backend.app.main:app", "--host", "0.0.0.0", "--port", "7860"]