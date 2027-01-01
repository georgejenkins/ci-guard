import java.net.HttpURLConnection;
import java.net.URL;

/** Gets a URL. This works with each Java since 8. */
public class Get {
  public static void main(String[] args) throws Exception {
    HttpURLConnection c = (HttpURLConnection) new URL(args[0]).openConnection();
    c.setRequestProperty("User-Agent", "curl/8");
    System.out.println(c.getResponseCode());
    System.exit(c.getResponseCode() == 200 ? 0 : 1);
  }
}
