// The matrix's JVM target (#219): a full collection, and so a safepoint, every
// 100ms until stdin closes.
public class Gc {
    public static void main(String[] args) throws Exception {
        System.out.println("ready");
        while (System.in.available() == 0) {
            System.gc();
            Thread.sleep(100);
        }
    }
}
