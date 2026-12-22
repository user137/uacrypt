// Run (from bindings/java, after `mvn compile`):
//   javac -cp target/classes -d target/examples-classes examples/*.java
//   java -cp "target/classes;target/examples-classes" Main <example> [directory]   (Windows)
//   java -cp "target/classes:target/examples-classes" Main <example> [directory]   (Linux/macOS)
// where <example> is one of: secretbox, box, box384, box512, secretstream-file, keys-and-files, sign, sign257, sign431,
// password-hashing, misc; the directory is for keys-and-files to leave its files in

public final class Main {
    private Main() {
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 1 && (args.length != 2 || !args[0].equals("keys-and-files"))) {
            System.err.println("usage: java Main <secretbox|box|box384|box512|secretstream-file|keys-and-files|sign|sign257|sign431|password-hashing|misc> [directory]");
            System.exit(1);
            return;
        }

        switch (args[0]) {
            case "secretbox":
                SecretBoxExample.run();
                break;
            case "box":
                BoxExample.run();
                break;
            case "box384":
                Box384Example.run();
                break;
            case "box512":
                Box512Example.run();
                break;
            case "secretstream-file":
                SecretStreamFileExample.run();
                break;
            case "keys-and-files":
                KeysAndFilesExample.run(args.length == 2 ? args[1] : null);
                break;
            case "sign":
                SignExample.run();
                break;
            case "sign257":
                Sign257Example.run();
                break;
            case "sign431":
                Sign431Example.run();
                break;
            case "password-hashing":
                PasswordHashingExample.run();
                break;
            case "misc":
                MiscExample.run();
                break;
            default:
                System.err.println("unknown example '" + args[0] + "'");
                System.exit(1);
        }
    }
}
