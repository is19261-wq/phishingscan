# PhishScan Deployment Guide

This guide will help you deploy PhishScan to a web hosting service.

## Prerequisites

- Python 3.14.3 or compatible version
- Git account (GitHub, GitLab, etc.)
- Account on a hosting platform (Render, PythonAnywhere, or Heroku)

## Quick Deployment Options

### Option 1: Render (Recommended - Free)

Render is a free hosting platform that's easy to use:

1. **Push your code to GitHub**
   ```bash
   git init
   git add .
   git commit -m "Initial commit"
   git branch -M main
   git remote add origin https://github.com/YOUR_USERNAME/phishscan.git
   git push -u origin main
   ```

2. **Deploy on Render**
   - Go to [render.com](https://render.com)
   - Sign up/login
   - Click "New +" → "Web Service"
   - Connect your GitHub repository
   - Build command: `pip install -r pd/requirements.txt`
   - Start command: `cd pd && gunicorn app:app`
   - Set environment variable: `PYTHONPATH=/opt/render/project/src/pd`

3. **Your app will be live at**: `https://your-app-name.onrender.com`

### Option 2: PythonAnywhere

PythonAnywhere is another good option for Python apps:

1. **Create account at [pythonanywhere.com](https://pythonanywhere.com)**

2. **Create a Web App**
   - Dashboard → "Create a new web app"
   - Choose "Flask" framework
   - Python version: 3.14

3. **Upload your files**
   - Use the web interface or git
   - Upload the `pd/` folder contents

4. **Configure the web app**
   - Working directory: `/home/yourusername/pd`
   - WSGI file: `/var/www/yourusername_pythonanywhere_com_wsgi.py`
   - Virtualenv: Create and install requirements

5. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

### Option 3: Heroku (Free tier limited)

1. **Install Heroku CLI**
   ```bash
   # Download from devcenter.heroku.com/heroku/cli
   ```

2. **Login and create app**
   ```bash
   heroku login
   heroku create phishscan-app
   ```

3. **Deploy**
   ```bash
   git push heroku main
   ```

## Environment Variables

Set these environment variables on your hosting platform:

- `SECRET_KEY`: Generate a random secret key (required for session security)
  - Generate one: `python -c "import secrets; print(secrets.token_hex(32))"`

## Important Notes

1. **Database**: The app uses SQLite (`data/users.db`). This file will be created automatically but won't persist if the hosting service uses ephemeral storage. For production, consider using PostgreSQL.

2. **Model File**: Ensure `model/phishing_model.pkl` is included in your deployment.

3. **Static Files**: The app serves static files from `static/` folder automatically.

4. **Security**: 
   - Set a strong `SECRET_KEY` environment variable
   - The app is currently in debug mode - consider disabling for production

## Troubleshooting

**App won't start:**
- Check logs on your hosting platform
- Ensure all dependencies are installed
- Verify the model file exists

**Database errors:**
- Ensure the `data/` directory is writable
- Check SQLite file permissions

**Static files not loading:**
- Verify static folder structure
- Check file paths in templates

## Custom Domain

To use a custom domain:
1. Purchase a domain (e.g., from Namecheap, GoDaddy)
2. Configure DNS settings on your hosting platform
3. Update the domain in your app configuration

## Monitoring

- Check application logs regularly
- Monitor resource usage (CPU, memory)
- Set up error tracking if needed

## Support

For issues specific to your hosting platform, check their documentation:
- Render: [render.com/docs](https://render.com/docs)
- PythonAnywhere: [help.pythonanywhere.com](https://help.pythonanywhere.com)
- Heroku: [devcenter.heroku.com](https://devcenter.heroku.com)
