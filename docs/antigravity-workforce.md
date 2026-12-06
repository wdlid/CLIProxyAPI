# Antigravity Enterprise with Workforce Identity Federation

CPA checks for an assigned Antigravity Enterprise license, uses its project and region for Business AI Code (BAIC) inference, and refreshes tokens through Google Security Token Service (STS). This integration uses CPA's experimental BAIC backend.

## Sign in from the management page

**Server setup:** Run the updated standalone CPA backend and management page. Install a current [Google Cloud CLI](https://docs.cloud.google.com/sdk/docs/install-sdk) on the CPA server (inside the container if applicable). `gcloud` must be on the server process's `PATH`. Users need only a browser on their own computer.

1. Open **OAuth → Antigravity Workforce (WIF)**. Enter the full provider resource (`locations/global/workforcePools/POOL_ID/providers/PROVIDER_ID`) and your licensed Google Cloud project ID. For browser sign-in, CPA uses that project for both license lookup and quota; your Workforce identity needs `serviceusage.services.use` there.
2. Select **Generate sign-in link**. Copy the link and open it on your own computer. CPA does not open a browser or start a callback listener.
3. Finish your organization's sign-in. Copy the full `http://localhost:8085/?…` URL from the address bar, even if localhost shows a connection error. Paste it into the same CPA dialog and submit it before the link expires (five minutes). A successful credential appears under **Auth Files**.

CPA runs `gcloud` in an isolated temporary directory behind the scenes. It does not read or overwrite the server user's normal Google Cloud credentials.

## Alternative: import a Workforce credential

Use this if your quota project differs from your license project or you already have Workforce Application Default Credentials (ADC).

1. Ask your administrator for your Workforce Identity Pool Provider resource, the GCP project for your Antigravity Enterprise license, and your approved quota project. Your federated identity needs access to Antigravity in the licensed project and `serviceusage.services.use` on the quota project. See [Google's Antigravity Enterprise setup](https://antigravity.google/docs/enterprise/) and [Workforce sign-in guide](https://docs.cloud.google.com/iam/docs/workforce-obtaining-short-lived-credentials).
2. Run the following on a trusted machine with a current Google Cloud CLI. Use the full Workforce provider resource. This sign-in overwrites any existing Application Default Credentials in the active gcloud config directory.

   ```sh
   gcloud iam workforce-pools create-login-config \
     'locations/global/workforcePools/POOL_ID/providers/PROVIDER_ID' \
     --output-file=workforce-login.json

   gcloud auth application-default login \
     --login-config=workforce-login.json \
     --billing-project=QUOTA_PROJECT_ID
   ```

3. Run the new CPA binary with the same config and auth store used by the server. Pass the **ADC file**, which contains the resulting credentials. `workforce-login.json` only configures browser sign-in.

   ```sh
   ./cli-proxy-api --config config.yaml \
     --antigravity-wif-import "${CLOUDSDK_CONFIG:-$HOME/.config/gcloud}/application_default_credentials.json" \
     --antigravity-wif-project LICENSE_PROJECT_ID
   ```

   Omit `--antigravity-wif-project` if the identity has exactly one matching Enterprise license. The ADC quota project and Enterprise license project can differ. The import creates one credential slot per Workforce provider, license project, and region; a repeat import replaces that slot. Keep both the ADC and CPA auth files private.

4. Start or reload CPA. In **Auth Files**, look for `Antigravity Workforce`. Query `/v1/models` and send a test prompt with a model listed by CPA and enabled for your license:

   ```sh
   curl --fail-with-body "$CPA_URL/v1/chat/completions" \
     -H "Authorization: Bearer $CPA_API_KEY" \
     -H 'Content-Type: application/json' \
     -d '{"model":"MODEL_ID","messages":[{"role":"user","content":"Reply with OK"}]}'
   ```

CPA uses its Antigravity model catalog for these credentials. The default Workforce catalog lists `gemini-4-hydrogen-high` instead of `gemini-4-hydrogen-xhigh`. Google still checks actual model access; a CPA listing does not confirm entitlement. If you configure an explicit `models.catalog` source, CPA uses its model IDs as supplied.

If Google ends the Workforce session, use **Re-sign in** on the credential under **Auth Files** (or sign in again under **OAuth → Antigravity Workforce (WIF)**) to renew tokens in place without deleting the credential. CPA doesn't display Enterprise quota. Gemini Enterprise administrators can check it under [Usage & spend](https://console.cloud.google.com/gemini-enterprise/usage-and-spending). Token counting and response compaction aren't available for this credential.
