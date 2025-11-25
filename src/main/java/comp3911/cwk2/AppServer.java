package comp3911.cwk2;

import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.server.HttpConnectionFactory;
import org.eclipse.jetty.server.SslConnectionFactory;
import org.eclipse.jetty.servlet.ServletHandler;
import org.eclipse.jetty.util.log.Log;
import org.eclipse.jetty.util.log.StdErrLog;
import org.eclipse.jetty.util.ssl.SslContextFactory;

public class AppServer {
  public static void main(String[] args) throws Exception {
    Log.setLog(new StdErrLog());

    Server server = new Server();
    
    // mitigation for flaw 5 : Using ssl key to enable HTTPS to encrypt packets sent
    SslContextFactory.Server sslContextFactory = new SslContextFactory.Server();
    sslContextFactory.setKeyStorePath("keystore.jks");
    sslContextFactory.setKeyStorePassword("password");
    sslContextFactory.setKeyManagerPassword("password");
    ServerConnector https = new ServerConnector(
      server,
      new SslConnectionFactory(sslContextFactory, "http/1.1"),
      new HttpConnectionFactory()
    );
    https.setPort(8080);
    server.setConnectors(new ServerConnector[] { https });


    ServletHandler handler = new ServletHandler();
    handler.addServletWithMapping(AppServlet.class, "/*");
    server.setHandler(handler);

    server.start();

    // Log the URL allowing Assessor to Clearly see HTTPS Changes
    System.out.println("\n========================================");
    System.out.println("Server started successfully!");
    System.out.println("URL: https://localhost:8080");
    System.out.println("========================================\n");

    server.join();
  }
}
