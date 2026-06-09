# Quick Deployment Steps for PhishScan

## Step 1: Create GitHub Repository

1. Go to https://github.com/new
2. Repository name: `phishscan` (or your preferred name)
3. Make it Public or Private (your choice)
4. Don't initialize with README (we already have one)
5. Click "Create repository"

## Step 2: Push to GitHub

Open PowerShell in the `c:\Users\MSI\Desktop\pd` directory and run:

```bash
git branch -M main
git remote add origin https://github.com/YOUR_USERNAME/phishscan.git
git push -u origin main
```

Replace `YOUR_USERNAME` with your actual GitHub username.

## Step 3: Deploy to Render (Free)

1. Go to https://dashboard.render.com/
2. Sign up or login
3. Click "New +" → "Web Service"
4. Click "Connect" next to GitHub
5. Authorize Render to access your GitHub
6. Select your `phishscan` repository
7. Configure the deployment:

   **Name**: `phishscan` (or any name you want)
   
   **Branch**: `main`
   
   **Root Directory**: `pd`
   
   **Build Command**:
   ```
   pip install -r requirements.txt
   ```
   
   **Start Command**:
   ```
   gunicorn app:app
   ```
   
   **Environment Variables**:
   - Click "Advanced" → "Add Environment Variable"
   - Key: `SECRET_KEY`
   - Value: Generate one with: `python -c "import secrets; print(secrets.token_hex(32))"`

8. Click "Create Web Service"

## Step 4: Wait for Deployment

- Render will build and deploy your app
- This takes 2-5 minutes
- You'll see a live URL when it's ready

## Step 5: Access Your App

Your app will be available at: `https://phishscan.onrender.com`

## Alternative: PythonAnywhere

If you prefer PythonAnywhere:

1. Create account at https://pythonanywhere.com
2. Create a "Web App" with Flask
3. Upload your files to the server
4. Install requirements: `pip install -r requirements.txt`
5. Configure the WSGI file to point to `app.py`

## Troubleshooting

**If deployment fails:**
- Check the Render logs for errors
- Ensure all files are in the `pd/` directory
- Verify the model file `model/phishing_model.pkl` exists

**If app won't start:**
- Check that gunicorn is installed
- Verify the start command is correct
- Check environment variables are set

## Important Notes

- The SQLite database (`data/users.db`) will be created automatically
- On Render, the database may reset on redeploy (use PostgreSQL for persistence)
- Set a strong SECRET_KEY environment variable for security
- Monitor your app's resource usage on the hosting platform
