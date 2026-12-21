package org.lilyco.webview;
import android.app.Activity;
import android.os.Bundle;
import android.webkit.*;
import java.io.*;
import java.util.concurrent.*;
import org.json.JSONObject;
public class MainActivity extends Activity {
  static { System.loadLibrary("lilyco_webview_android"); }
  static native boolean validate(String manifest);
  static native boolean allows(String manifest, String target);
  static final String URL = "https://dma.lilyco.invalid/";
  static final String CONFIG =
      "id = \"dev.lilyco.dma\"\nname = \"DMA\"\nentry = \"" + URL +
      "\"\nwidth = 1280\nheight = 800\n";
  WebView web;
  volatile boolean busy, testing;
  volatile Process proc, test;
  String text(InputStream input) throws IOException {
    try (BufferedReader r =
             new BufferedReader(new InputStreamReader(input, "UTF-8"))) {
      StringBuilder b = new StringBuilder();
      String line;
      while ((line = r.readLine()) != null)
        b.append(line).append('\n');
      return b.toString();
    }
  }
  String asset(String file) throws IOException {
    return text(getAssets().open(file));
  }
  @Override
  public void onCreate(Bundle s) {
    super.onCreate(s);
    if (!validate(CONFIG) || !allows(CONFIG, URL))
      throw new IllegalStateException("manifest");
    web = new WebView(this);
    web.setBackgroundColor(0xff101519);
    android.widget.FrameLayout frame = new android.widget.FrameLayout(this);
    frame.addView(web);
    setContentView(frame);
    frame.setOnApplyWindowInsetsListener((v, i) -> {
      android.graphics.Insets p =
          i.getInsets(android.view.WindowInsets.Type.systemBars() |
                      android.view.WindowInsets.Type.displayCutout());
      v.setPadding(p.left, p.top, p.right, p.bottom);
      return i;
    });
    WebSettings settings = web.getSettings();
    settings.setJavaScriptEnabled(true);
    settings.setAllowFileAccess(false);
    settings.setAllowContentAccess(false);
    settings.setBlockNetworkLoads(true);
    web.setWebViewClient(new WebViewClient() {
      public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest r) {
        return true;
      }
    });
    web.addJavascriptInterface(new Object() {
      @JavascriptInterface
      public synchronized void sample() {
        if (busy || isDestroyed())
          return;
        busy = true;
        new Thread(() -> collect(0)).start();
      }
      @JavascriptInterface
      public synchronized void benchmark() {
        if (testing || isDestroyed())
          return;
        testing = true;
        new Thread(() -> collect(1)).start();
      }
      @JavascriptInterface
      public synchronized void npu() {
        if (testing || isDestroyed())
          return;
        testing = true;
        new Thread(() -> collect(2)).start();
      }
    }, "Dma");
    try {
      web.loadDataWithBaseURL(URL, asset("page.html"), "text/html", "UTF-8",
                              null);
    } catch (IOException e) {
      throw new RuntimeException(e);
    }
  }
  void collect(int mode) {
    boolean gpu = mode != 0;
    String result = "";
    Process p = null;
    try {
      String cmd = gpu ? "src='" +
                             getApplicationInfo().nativeLibraryDir.replace(
                                 "'", "'\\''") +
                             (mode == 2 ? "/libhtptest.so'\nkind=npu\n"
                                        : "/libprobe.so'\nkind=gpu\n") +
                             asset("gpu.sh")
                       : asset("stats.sh");
      p = new ProcessBuilder("su", "-c", cmd).redirectErrorStream(true).start();
      if (gpu)
        test = p;
      else
        proc = p;
      final Process child = p;
      FutureTask<String> output =
          new FutureTask<>(() -> text(child.getInputStream()));
      new Thread(output).start();
      if (p.waitFor(30, TimeUnit.SECONDS)) {
        String raw = output.get(3, TimeUnit.SECONDS);
        if (p.exitValue() == 0) {
          result = raw;
          if (!gpu) {
            try {
              for (String line :
                   text(new FileInputStream("/proc/self/status")).split("\n"))
                if (line.startsWith("VmPTE:"))
                  result += "\nVmPTE " +
                            line.substring(6).trim().split(" ")[0] + "\n";
            } catch (IOException ignored) {
            }
          }
        } else if (gpu)
          result = "失败 (" + p.exitValue() + ") " + raw;
      }
    } catch (Exception ignored) {
    } finally {
      if (p != null && p.isAlive())
        p.destroyForcibly();
      if (gpu) {
        test = null;
        testing = false;
      } else {
        proc = null;
        busy = false;
      }
    }
    String payload = JSONObject.quote(result);
    runOnUiThread(() -> {
      if (!isDestroyed())
        web.evaluateJavascript((mode == 2 ? "window.npuDone("
                                : gpu     ? "window.gpuDone("
                                          : "window.receive(") +
                                   payload + ")",
                               null);
    });
  }
  @Override
  protected void onDestroy() {
    Process p = proc, t = test;
    if (p != null)
      p.destroyForcibly();
    if (t != null)
      t.destroyForcibly();
    web.destroy();
    super.onDestroy();
  }
}
