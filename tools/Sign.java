import java.nio.file.*;
import java.util.*;
import java.security.*;
import java.nio.charset.StandardCharsets;

// Writes only the signed tow-v1 descriptor.
class Sign {
 static String b64(byte[] b){return Base64.getEncoder().encodeToString(b);}
 public static void main(String[] args)throws Exception{
  Path home=Paths.get(args[0]),out=Paths.get(args[1]);
  char[] pass=Files.readString(home.resolve("password")).trim().toCharArray();
  KeyStore ks=KeyStore.getInstance(home.resolve("preview.p12").toFile(),pass);
  String data="tow-v1 "+args[2]+" "+args[3];
  Signature sig=Signature.getInstance("SHA256withRSA");
  sig.initSign((PrivateKey)ks.getKey("towthrow",pass));
  sig.update(data.getBytes(StandardCharsets.US_ASCII));
  Files.writeString(out.resolve("site/updates/latest.txt"),data+" "+b64(sig.sign()));
 }
}
