package ua.dstucrypto.dstucore;

import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.io.IOException;
import java.lang.reflect.AnnotatedElement;
import java.lang.reflect.Constructor;
import java.lang.reflect.Executable;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * T-335/D-276: this binding against the shared API spec ({@code crates/dstu-core/tests/vectors/api/}):
 * every operation and constant exists under its spec name, every old name still works but is
 * {@code @Deprecated}, and every behavior case gives the spec's outcome and error category
 * ({@code docs/api-spec.md}). Mirrors {@code bindings/python/tests/test_api_spec.py}.
 */
class ApiSpecTest {
    private static final String PKG = "ua.dstucrypto.dstucore.";

    /** docs/api-spec.md: the class each error category throws in Java. */
    private static final Map<String, Class<? extends Throwable>> CATEGORY = new HashMap<>();

    static {
        CATEGORY.put("argument", IllegalArgumentException.class);
        CATEGORY.put("crypto", DstuException.class);
        CATEGORY.put("state", IllegalStateException.class);
    }

    private static Map<String, Object> load(String name) throws IOException {
        byte[] bytes = Files.readAllBytes(RepoRoot.find().resolve("crates").resolve("dstu-core")
                .resolve("tests").resolve("vectors").resolve("api").resolve(name));
        return Json.obj(Json.parse(new String(bytes, StandardCharsets.UTF_8)));
    }

    private static Map<String, String> names() throws IOException {
        Map<String, String> names = new HashMap<>();
        for (Object op : Json.arr(load("operations.json").get("operations"))) {
            Map<String, Object> o = Json.obj(op);
            names.put((String) o.get("id"), (String) Json.obj(o.get("names")).get("java"));
        }
        return names;
    }

    private static Class<?> type(String name) throws ClassNotFoundException {
        return Class.forName(PKG + name);
    }

    /** The public methods or constructors {@code name} denotes ("Class" is the constructor). */
    private static List<Executable> resolve(String name) throws ClassNotFoundException {
        int dot = name.indexOf('.');
        List<Executable> found = new ArrayList<>();
        if (dot < 0) {
            found.addAll(Arrays.asList(type(name).getConstructors()));
            return found;
        }
        String method = name.substring(dot + 1);
        for (Method m : type(name.substring(0, dot)).getMethods()) {
            if (m.getName().equals(method)) {
                found.add(m);
            }
        }
        return found;
    }

    @Test
    void everyOperationExistsAndOnlyTheM163OnesAreDeprecated() throws Exception {
        for (Map.Entry<String, String> e : names().entrySet()) {
            List<Executable> found = resolve(e.getValue());
            assertFalse(found.isEmpty(), e.getKey() + ": " + e.getValue());
            boolean legacy = e.getKey().startsWith("sign.");
            for (Executable x : found) {
                boolean deprecated = x.isAnnotationPresent(Deprecated.class)
                        || x.getDeclaringClass().isAnnotationPresent(Deprecated.class);
                assertEquals(legacy, deprecated, e.getValue());
            }
        }
    }

    @Test
    void everyConstantHasTheSpecValue() throws Exception {
        for (Object c : Json.arr(load("operations.json").get("constants"))) {
            Map<String, Object> constant = Json.obj(c);
            String name = (String) Json.obj(constant.get("names")).get("java");
            int dot = name.indexOf('.');
            long value = type(name.substring(0, dot)).getField(name.substring(dot + 1)).getInt(null);
            assertEquals(((Long) constant.get("value")).longValue(), value, name);
        }
    }

    @Test
    void everyOldNameStillWorksAndIsDeprecated() throws Exception {
        for (Object a : Json.arr(Json.obj(load("operations.json").get("deprecated_aliases")).get("java"))) {
            Map<String, Object> alias = Json.obj(a);
            AnnotatedElement old = type((String) alias.get("old"));
            assertTrue(old.isAnnotationPresent(Deprecated.class), (String) alias.get("old"));
            assertNotNull(type((String) alias.get("new")));
        }
    }

    private static byte[] bytes(Object o) {
        return o instanceof String ? ((String) o).getBytes(StandardCharsets.UTF_8) : (byte[]) o;
    }

    private static Object arg(Map<String, Object> spec, Map<String, Object> saved) {
        String kind = spec.keySet().iterator().next();
        Object value = spec.get(kind);
        switch (kind) {
            case "hex":
                return hex((String) value);
            case "fill":
                List<Object> fill = Json.arr(value);
                byte[] filled = new byte[((Long) fill.get(1)).intValue()];
                Arrays.fill(filled, (byte) ((Long) fill.get(0)).intValue());
                return filled;
            case "ref":
                return saved.get(value);
            case "flip":
                byte[] flipped = bytes(saved.get(value)).clone();
                int at = ((Long) spec.get("at")).intValue();
                flipped[at < 0 ? flipped.length + at : at] ^= 1;
                return flipped;
            case "append":
                byte[] head = bytes(saved.get(value));
                byte[] tail = hex((String) spec.get("hex"));
                byte[] joined = Arrays.copyOf(head, head.length + tail.length);
                System.arraycopy(tail, 0, joined, head.length, tail.length);
                return joined;
            case "int":
            case "text":
                return value;
            case "tag":
                // The wire value; an int parameter takes it as is, the enum by index.
                return (long) Arrays.asList("message", "push", "rekey", "final").indexOf(value);
            case "utf8":
                return ((String) value).getBytes(StandardCharsets.UTF_8);
            default:
                throw new IllegalArgumentException("unknown argument kind " + kind);
        }
    }

    private static byte[] hex(String s) {
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        }
        return out;
    }

    /**
     * What the binding itself threw. Only this counts for an error step: reflection's own
     * {@code IllegalArgumentException} on an argument-type mismatch would otherwise pass for the
     * binding's argument error.
     */
    private static final class Raised extends Exception {
        private static final long serialVersionUID = 1L;

        Raised(Throwable cause) {
            super(cause);
        }
    }

    /** A spec value the parameter's Java type cannot hold, so no call happens (an enum index). */
    private static final class ForeclosedByType extends RuntimeException {
        private static final long serialVersionUID = 1L;

        ForeclosedByType(String message) {
            super(message);
        }
    }

    /** Converts a spec value to {@code type}: bytes, a string, an integer, or an enum by its index. */
    private static Object convert(Object value, Class<?> type) {
        if (value instanceof Long) {
            long n = (Long) value;
            if (type == long.class) {
                return n;
            }
            if (type == int.class) {
                return (int) n;
            }
            if (type.isEnum()) {
                Object[] constants = type.getEnumConstants();
                if (n < 0 || n >= constants.length) {
                    // No value of the enum parameter exists for it: the type rejects the argument
                    // before the call, which is this binding's argument error for that case.
                    throw new ForeclosedByType(type.getSimpleName() + " has no value " + n);
                }
                return constants[(int) n];
            }
        }
        return value;
    }

    private static Object call(String name, Map<String, Object> step, Map<String, Object> saved, List<Object> args)
            throws Throwable {
        Object target = step.containsKey("on") ? saved.get(step.get("on")) : null;
        for (Executable x : resolve(name)) {
            if (x.getParameterCount() != args.size()) {
                continue;
            }
            boolean isStatic = x instanceof Method && Modifier.isStatic(x.getModifiers());
            if (x instanceof Method && (target == null) != isStatic) {
                continue;
            }
            Object[] converted = new Object[args.size()];
            for (int i = 0; i < converted.length; i++) {
                converted[i] = convert(args.get(i), x.getParameterTypes()[i]);
            }
            try {
                if (x instanceof Constructor) {
                    return ((Constructor<?>) x).newInstance(converted);
                }
                return ((Method) x).invoke(target, converted);
            } catch (InvocationTargetException e) {
                throw new Raised(e.getCause());
            }
        }
        throw new AssertionError("no overload of " + name + " takes " + args.size() + " arguments");
    }

    @TestFactory
    List<DynamicTest> behavesAsSpecified() throws IOException {
        Map<String, String> names = names();
        List<DynamicTest> tests = new ArrayList<>();
        for (Object c : Json.arr(load("behavior.json").get("cases"))) {
            Map<String, Object> testCase = Json.obj(c);
            tests.add(DynamicTest.dynamicTest((String) testCase.get("name"), () -> run(testCase, names)));
        }
        return tests;
    }

    private static void run(Map<String, Object> testCase, Map<String, String> names) throws Throwable {
        Map<String, Object> saved = new HashMap<>();
        for (Object s : Json.arr(testCase.get("steps"))) {
            Map<String, Object> step = Json.obj(s);
            String op = (String) step.get("op");
            String name = names.get(op);
            List<Object> args = new ArrayList<>();
            for (Object a : Json.arr(step.get("args"))) {
                args.add(arg(Json.obj(a), saved));
            }
            Map<String, Object> expect = Json.obj(step.get("expect"));
            String kind = expect.keySet().iterator().next();
            Object want = expect.get(kind);
            if (kind.equals("error")) {
                try {
                    call(name, step, saved, args);
                } catch (Raised e) {
                    assertInstanceOf(CATEGORY.get(want), e.getCause(), op + ": " + e.getCause());
                    continue;
                } catch (ForeclosedByType e) {
                    assertEquals("argument", want, op + ": " + e.getMessage());
                    continue;
                }
                fail(op + " did not fail");
            }
            Object got = call(name, step, saved, args);
            switch (kind) {
                case "ok":
                    break;
                case "returns":
                    assertEquals(want, got, op);
                    break;
                case "equals":
                    assertArrayEquals(bytes(arg(Json.obj(want), saved)), bytes(got), op);
                    break;
                case "not_equals":
                    assertFalse(Arrays.equals(bytes(arg(Json.obj(want), saved)), bytes(got)), op);
                    break;
                case "length":
                    assertEquals(((Long) want).intValue(), bytes(got).length, op);
                    break;
                default:
                    throw new IllegalArgumentException("unknown expectation " + kind);
            }
            if (step.containsKey("save")) {
                saved.put((String) step.get("save"), got);
            }
        }
    }
}
