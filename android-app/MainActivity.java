package org.lilyco.webview;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.FrameLayout;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;

/**
 * Standalone lilyco-webview Android host for Android DMA Workbench.
 * Validates its loopback manifest through liblilyco_webview_android.so JNI,
 * extracts bundled web/dist + config/i18n.toml, launches libandroid_dma_server.so
 * on 127.0.0.1:8742 (with root/KernelSU -> unprivileged fallback), and renders
 * the @lyco-team/lilyco-ui workbench with error fallback and file chooser support.
 */
public class MainActivity extends Activity {
  static {
    System.loadLibrary("lilyco_webview_android");
  }

  static native boolean validate(String manifest);
  static native boolean allows(String manifest, String target);

  private static final int FILE_CHOOSER_REQ = 4201;
  private static final String ENTRY_URL = "http://127.0.0.1:8742/";
  private static final String HEALTH_URL = "http://127.0.0.1:8742/api/health";
  private static final String MANIFEST =
      "id = \"dev.lilyco.dma.workbench\"\n"
          + "name = \"DMA Workbench\"\n"
          + "entry = \"" + ENTRY_URL + "\"\n"
          + "width = 1280\n"
          + "height = 840\n";

  private WebView web;
  private volatile Process serverProc;
  private ValueCallback<Uri[]> fileUploadCallback;

  @Override
  protected void onCreate(Bundle savedInstanceState) {
    super.onCreate(savedInstanceState);
    if (!validate(MANIFEST) || !allows(MANIFEST, ENTRY_URL)) {
      throw new IllegalStateException("lilyco-webview manifest validation failed");
    }

    web = new WebView(this);
    web.setBackgroundColor(0xff101519);
    FrameLayout root = new FrameLayout(this);
    root.addView(web);
    setContentView(root);

    root.setOnApplyWindowInsetsListener((v, insets) -> {
      android.graphics.Insets p = insets.getInsets(
          android.view.WindowInsets.Type.systemBars()
              | android.view.WindowInsets.Type.displayCutout());
      v.setPadding(p.left, p.top, p.right, p.bottom);
      return insets;
    });

    WebSettings settings = web.getSettings();
    settings.setJavaScriptEnabled(true);
    settings.setDomStorageEnabled(true);
    settings.setSupportZoom(false);
    settings.setBuiltInZoomControls(false);
    settings.setDisplayZoomControls(false);
    settings.setAllowFileAccess(false);
    settings.setAllowContentAccess(true);

    web.setWebViewClient(new WebViewClient() {
      @Override
      public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest req) {
        String target = req.getUrl().toString();
        return !allows(MANIFEST, target);
      }

      @Override
      public void onReceivedError(WebView view, WebResourceRequest req, WebResourceError err) {
        if (req.isForMainFrame()) {
          showFallbackError(view, String.valueOf(err.getDescription()));
        }
      }
    });

    web.setWebChromeClient(new WebChromeClient() {
      @Override
      public boolean onShowFileChooser(
          WebView view,
          ValueCallback<Uri[]> filePathCallback,
          FileChooserParams fileChooserParams) {
        if (fileUploadCallback != null) {
          fileUploadCallback.onReceiveValue(null);
        }
        fileUploadCallback = filePathCallback;
        Intent intent = new Intent(Intent.ACTION_GET_CONTENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        try {
          startActivityForResult(Intent.createChooser(intent, "选择配置文件"), FILE_CHOOSER_REQ);
          return true;
        } catch (Exception e) {
          fileUploadCallback = null;
          return false;
        }
      }
    });

    web.loadDataWithBaseURL(
        ENTRY_URL,
        "<!doctype html><html lang='zh-CN'><body style='background:#101519;color:#e5e7eb;"
            + "font-family:sans-serif;display:flex;align-items:center;justify-content:center;"
            + "height:100vh;margin:0'><div>正在启动本机 DMA Workbench 服务...</div></body></html>",
        "text/html",
        "UTF-8",
        null);

    new Thread(this::bootAndLoad).start();
  }

  @Override
  protected void onActivityResult(int requestCode, int resultCode, Intent data) {
    super.onActivityResult(requestCode, resultCode, data);
    if (requestCode == FILE_CHOOSER_REQ && fileUploadCallback != null) {
      Uri[] results = null;
      if (resultCode == RESULT_OK && data != null && data.getData() != null) {
        results = new Uri[] {data.getData()};
      }
      fileUploadCallback.onReceiveValue(results);
      fileUploadCallback = null;
    }
  }

  private void bootAndLoad() {
    try {
      File baseDir = new File(getFilesDir(), "workbench");
      extractAssetTree("web", new File(baseDir, "web"));
      extractAssetTree("config", new File(baseDir, "config"));

      if (!isHealthy()) {
        startServer(baseDir);
      }

      boolean ready = false;
      for (int i = 0; i < 40; i++) {
        if (isHealthy()) {
          ready = true;
          break;
        }
        Thread.sleep(150);
      }

      final boolean ok = ready;
      runOnUiThread(() -> {
        if (isDestroyed()) return;
        if (ok) {
          web.loadUrl(ENTRY_URL);
        } else {
          showFallbackError(web, "本机回环服务 127.0.0.1:8742 启动超时");
        }
      });
    } catch (Exception e) {
      runOnUiThread(() -> {
        if (!isDestroyed()) {
          showFallbackError(web, e.getMessage());
        }
      });
    }
  }

  private void startServer(File baseDir) throws IOException {
    String bin = getApplicationInfo().nativeLibraryDir + "/libandroid_dma_server.so";
    String staticDir = new File(baseDir, "web").getAbsolutePath();
    String i18nPath = new File(baseDir, "config/i18n.toml").getAbsolutePath();
    String cmd = "'" + bin.replace("'", "'\\''") + "'"
        + " --bind 127.0.0.1:8742"
        + " --static-dir '" + staticDir.replace("'", "'\\''") + "'"
        + " --i18n-path '" + i18nPath.replace("'", "'\\''") + "'";
    try {
      Process p = new ProcessBuilder("su", "-c", cmd).redirectErrorStream(true).start();
      Thread.sleep(250);
      if (p.isAlive() || isHealthy()) {
        serverProc = p;
        return;
      }
    } catch (Exception ignored) {
      // Fallback to unprivileged loopback server.
    }
    serverProc = new ProcessBuilder(
        bin,
        "--bind", "127.0.0.1:8742",
        "--static-dir", staticDir,
        "--i18n-path", i18nPath)
        .redirectErrorStream(true)
        .start();
  }

  private boolean isHealthy() {
    HttpURLConnection conn = null;
    try {
      conn = (HttpURLConnection) new URL(HEALTH_URL).openConnection();
      conn.setConnectTimeout(300);
      conn.setReadTimeout(300);
      return conn.getResponseCode() == 200;
    } catch (Exception ignored) {
      return false;
    } finally {
      if (conn != null) conn.disconnect();
    }
  }

  private void extractAssetTree(String assetPath, File dst) throws IOException {
    String[] children = getAssets().list(assetPath);
    if (children != null && children.length > 0) {
      if (!dst.exists() && !dst.mkdirs()) {
        throw new IOException("mkdirs failed: " + dst);
      }
      for (String child : children) {
        extractAssetTree(assetPath + "/" + child, new File(dst, child));
      }
    } else {
      File parent = dst.getParentFile();
      if (parent != null && !parent.exists()) {
        parent.mkdirs();
      }
      try (InputStream in = getAssets().open(assetPath);
           FileOutputStream out = new FileOutputStream(dst)) {
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) > 0) {
          out.write(buf, 0, n);
        }
      }
    }
  }

  private void showFallbackError(WebView view, String detail) {
    String safe = detail == null ? "未知错误" : detail.replace("<", "&lt;").replace(">", "&gt;");
    String html = "<!doctype html><html lang='zh-CN'><meta name='viewport' "
        + "content='width=device-width,initial-scale=1'><body style='background:#101519;"
        + "color:#f3f4f6;font-family:sans-serif;padding:24px;line-height:1.6'>"
        + "<h2 style='margin:0 0 8px'>页面加载失败</h2>"
        + "<p style='color:#9ca3af;font-size:14px'>" + safe + "</p>"
        + "<button onclick='location.href=\"" + ENTRY_URL + "\"' "
        + "style='min-height:44px;padding:10px 20px;border:none;border-radius:8px;"
        + "background:#4f46e5;color:#fff;font-size:16px'>重新加载</button></body></html>";
    view.loadDataWithBaseURL(ENTRY_URL, html, "text/html", "UTF-8", null);
  }

  @Override
  protected void onDestroy() {
    Process p = serverProc;
    if (p != null) {
      p.destroyForcibly();
      serverProc = null;
    }
    if (web != null) {
      web.destroy();
    }
    super.onDestroy();
  }
}
