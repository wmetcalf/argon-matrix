package argonmatrix;

public final class ArgonMatrixTest {
    public static void main(String[] args) {
        try (ArgonMatrix engine = new ArgonMatrix()) {
            engine.close();
        }
    }
}
