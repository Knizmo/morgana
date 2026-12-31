import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.file.FileSystem;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * Builds the Morgana installer for the system it runs on: a .msi on Windows; a .tar.gz, and a .deb
 * if the Debian tools are installed, on Linux. See README.md, "Release".
 *
 * <p>Usage, from the repository root with JDK 21: {@code java packaging/Package.java}
 */
public class Package {

    /** WiX makes the .msi for jpackage. The download is refused if its checksum is different. */
    private static final String WIX_URL =
            "https://github.com/wixtoolset/wix3/releases/download/wix3141rtm/wix314-binaries.zip";
    private static final String WIX_SHA256 =
            "6ac824e1642d6f7277d0ed7ea09411a508f6116ba6fae0aa5f2c7daa2ff43d31";

    /** Must never change: Windows uses it to replace the old version. */
    private static final String UPGRADE_UUID = "7b1f0c52-5a0e-4a57-9c0e-3d1f6f2f8a41";

    private static final String MODULES =
            "java.desktop,java.management,java.naming,java.sql,javafx.controls,javafx.fxml";

    private static final boolean WINDOWS = System.getProperty("os.name").startsWith("Windows");
    private static final Path JDK_BIN = Path.of(System.getProperty("java.home"), "bin");
    private static final Path WORK = Path.of("target", "package");
    private static final Path LIBS = WORK.resolve("libs");
    private static final Path JAVAFX = WORK.resolve("javafx");
    private static final Path APP = WORK.resolve("app");
    private static final Path RUNTIME = WORK.resolve("runtime");
    private static final Path RELEASE = Path.of("target", "release");

    public static void main(String[] args) throws Exception {
        String os = System.getProperty("os.name");
        if (!WINDOWS && !os.equals("Linux")) {
            throw new IllegalStateException("Only Windows and Linux are supported, not " + os);
        }
        step("Build, run all tests, write the SBOM");
        maven("clean", "verify");
        step("Collect the libraries");
        maven("dependency:copy-dependencies", "-DincludeScope=runtime", "-DoutputDirectory=" + LIBS);
        String pomVersion = pomVersion();
        sortLibraries(pomVersion);

        step("Remove the Weka GUI");
        for (Path jar : files(APP, name -> name.startsWith("weka-stable-"))) {
            takeOut(jar, "/weka/(gui|knowledgeflow)/.*", null);
        }
        step("Check the AI model");
        run(JDK_BIN.resolve("java"), "-cp", APP + java.io.File.separator + "*",
                Path.of("packaging", "CheckModel.java"));

        step("Make the Java runtime (jlink)");
        makeRuntime();

        String version = pomVersion.replace("-SNAPSHOT", "");
        Files.createDirectories(RELEASE);
        if (WINDOWS) {
            packageForWindows(version);
        } else {
            packageForLinux(version);
        }
        writeSbomAndChecksums(version);
    }

    private static String pomVersion() throws IOException {
        Matcher version = Pattern.compile("<artifactId>morgana</artifactId>\\s*<version>([^<]+)<")
                .matcher(Files.readString(Path.of("pom.xml")));
        if (!version.find()) {
            throw new IllegalStateException("No version found in pom.xml");
        }
        return version.group(1);
    }

    /** JavaFX becomes part of the Java runtime; everything else goes next to the app. */
    private static void sortLibraries(String pomVersion) throws IOException {
        Files.createDirectories(JAVAFX);
        Files.createDirectories(APP);
        for (Path jar : files(LIBS, name -> name.endsWith(".jar"))) {
            String name = jar.getFileName().toString();
            if (!name.startsWith("javafx-")) {
                Files.move(jar, APP.resolve(name));
            } else if (name.matches(".*-(win|linux.*)\\.jar")) { // the others are empty
                Files.move(jar, JAVAFX.resolve(name));
            }
        }
        Files.copy(Path.of("target", "morgana-" + pomVersion + ".jar"), APP.resolve("morgana.jar"));
    }

    /**
     * Otherwise JavaFX unpacks its native libraries to the user's home folder, where any program can
     * replace them.
     */
    private static void makeRuntime() throws Exception {
        Path natives = Files.createDirectories(WORK.resolve("natives"));
        for (Path jar : files(JAVAFX, name -> true)) {
            takeOut(jar, ".*\\.(dll|so)", natives);
        }
        run(JDK_BIN.resolve("jlink"), "--module-path", JAVAFX, "--add-modules", MODULES,
                "--strip-java-debug-attributes", "--strip-native-commands", "--no-header-files",
                "--no-man-pages", "--compress", "zip-6", "--output", RUNTIME);
        Path target = RUNTIME.resolve(WINDOWS ? "bin" : "lib");
        for (Path file : files(natives, name -> true)) {
            // The runtime already has its own copies of the Microsoft DLLs: keep those.
            if (Files.notExists(target.resolve(file.getFileName()))) {
                Files.copy(file, target.resolve(file.getFileName()));
            }
        }
    }

    private static void packageForWindows(String version) throws Exception {
        step("Download WiX");
        Path wix = downloadWix();
        step("Make the .msi (jpackage)");
        jpackage("msi", version, "morgana.ico", RELEASE, wix,
                "--win-menu", "--win-shortcut", "--win-upgrade-uuid", UPGRADE_UUID);
    }

    private static void packageForLinux(String version) throws Exception {
        step("Make the .tar.gz (jpackage)");
        Path image = WORK.resolve("image");
        jpackage("app-image", version, "morgana.png", image, null);
        Path installer = image.resolve("Morgana").resolve("install.sh");
        Files.copy(Path.of("packaging", "install.sh"), installer);
        Files.setPosixFilePermissions(installer, PosixFilePermissions.fromString("rwxr-xr-x"));
        String name = "Morgana-" + version + "-linux-" + System.getProperty("os.arch") + ".tar.gz";
        run(Path.of("tar"), "-czf", RELEASE.resolve(name), "-C", image, "Morgana");

        if (!onPath("dpkg-deb") || !onPath("fakeroot")) {
            System.out.println("No .deb: it needs dpkg-deb and fakeroot (sudo apt install fakeroot)");
            return;
        }
        step("Make the .deb (jpackage)");
        jpackage("deb", version, "morgana.png", RELEASE, null, "--linux-package-name", "morgana",
                "--linux-shortcut", "--linux-menu-group", "Utility");
    }

    private static void jpackage(String type, String version, String icon, Path destination,
            Path tools, String... options) throws Exception {
        List<Object> command = new ArrayList<>(List.of(JDK_BIN.resolve("jpackage"),
                "--type", type, "--name", "Morgana", "--app-version", version,
                "--vendor", "Morgana", "--description", "Morgana password manager",
                "--icon", Path.of("packaging", icon), "--input", APP,
                "--main-jar", "morgana.jar", "--main-class", "com.morgana.MorganaApp",
                "--runtime-image", RUNTIME, "--dest", destination,
                // Other programs cannot ask the running app for a copy of its memory,
                // and a crash does not write that memory to a file.
                "--java-options", "-XX:+DisableAttachMechanism",
                "--java-options", "-XX:-CreateCoredumpOnCrash"));
        command.addAll(List.of(options));
        run(tools, command);
    }

    private static Path downloadWix() throws Exception {
        // Trust what Windows trusts: some antivirus programs replace website certificates.
        System.setProperty("javax.net.ssl.trustStoreType", "Windows-ROOT");
        byte[] zip;
        try (InputStream in = URI.create(WIX_URL).toURL().openStream()) {
            zip = in.readAllBytes();
        }
        if (!sha256(zip).equals(WIX_SHA256)) {
            throw new IllegalStateException("WiX has the wrong checksum: not using it");
        }
        Path folder = Files.createDirectories(WORK.resolve("wix")).toAbsolutePath();
        try (ZipInputStream in = new ZipInputStream(new java.io.ByteArrayInputStream(zip))) {
            for (ZipEntry entry = in.getNextEntry(); entry != null; entry = in.getNextEntry()) {
                Path file = folder.resolve(entry.getName()).normalize();
                if (!entry.isDirectory() && file.startsWith(folder)) {
                    Files.createDirectories(file.getParent());
                    Files.copy(in, file);
                }
            }
        }
        return folder;
    }

    private static void writeSbomAndChecksums(String version) throws Exception {
        String system = WINDOWS ? "windows" : "linux";
        Files.copy(Path.of("target", "bom.json"),
                RELEASE.resolve("Morgana-" + version + "-" + system + "-sbom.json"));
        StringBuilder sums = new StringBuilder();
        for (Path file : files(RELEASE, name -> true)) {
            sums.append(sha256(Files.readAllBytes(file))).append("  ").append(file.getFileName())
                    .append('\n');
        }
        Files.writeString(RELEASE.resolve("SHA256SUMS-" + system + ".txt"), sums);
        System.out.println("\nDone. Files in " + RELEASE + ":\n" + sums);
    }

    /** Deletes the matching files from a jar, after copying them to {@code saveTo} if it is given. */
    private static void takeOut(Path jar, String pattern, Path saveTo) throws IOException {
        try (FileSystem zip = FileSystems.newFileSystem(jar);
                Stream<Path> all = Files.walk(zip.getPath("/"))) {
            for (Path file : all.filter(Files::isRegularFile)
                    .filter(path -> path.toString().matches(pattern)).toList()) {
                if (saveTo != null) {
                    Files.copy(file, saveTo.resolve(file.getFileName().toString()));
                }
                Files.delete(file);
            }
        }
    }

    private static List<Path> files(Path folder, Predicate<String> name) throws IOException {
        try (Stream<Path> all = Files.list(folder)) {
            return all.filter(file -> name.test(file.getFileName().toString())).sorted().toList();
        }
    }

    private static boolean onPath(String tool) {
        return Stream.of(System.getenv("PATH").split(java.io.File.pathSeparator))
                .anyMatch(folder -> Files.isExecutable(Path.of(folder, tool)));
    }

    private static String sha256(byte[] bytes) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    }

    private static void step(String name) {
        System.out.println("== " + name);
    }

    private static void maven(String... goals) throws Exception {
        List<Object> command = new ArrayList<>(WINDOWS
                ? List.of("cmd", "/c", ".\\mvnw.cmd") : List.of("./mvnw"));
        command.addAll(List.of("-B", "-q"));
        command.addAll(List.of(goals));
        run(null, command);
    }

    private static void run(Object... command) throws Exception {
        run(null, List.of(command));
    }

    /** @param tools a folder to add to PATH for this command, or null */
    private static void run(Path tools, List<?> command) throws Exception {
        ProcessBuilder process = new ProcessBuilder(command.stream().map(Object::toString).toList());
        if (tools != null) {
            Map<String, String> environment = process.environment();
            environment.merge("PATH", tools.toString(),
                    (old, added) -> added + java.io.File.pathSeparator + old);
        }
        int exit = process.inheritIO().start().waitFor();
        if (exit != 0) {
            throw new IllegalStateException(command.get(0) + " failed with code " + exit);
        }
    }
}
