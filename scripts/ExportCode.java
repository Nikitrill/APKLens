// Export native functions as C-like pseudocode, with a machine-readable summary.
// @category APKLens
import ghidra.app.util.headless.HeadlessScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

public class ExportCode extends HeadlessScript {
    public void run() throws Exception {
        String[] args = getScriptArgs();
        Path target = Path.of(args[0]);
        Files.createDirectories(target.getParent());
        DecompInterface decompiler = new DecompInterface();
        int exported = 0, failed = 0;
        if (!decompiler.openProgram(currentProgram)) throw new Exception("Cannot open program");
        try (PrintWriter out = new PrintWriter(Files.newBufferedWriter(target, StandardCharsets.UTF_8))) {
            out.println("/* Decompiled pseudocode, not original source. */");
            FunctionIterator functions = currentProgram.getFunctionManager().getFunctions(true);
            while (functions.hasNext() && !monitor.isCancelled()) {
                Function fn = functions.next();
                if (fn.isExternal()) continue;
                DecompileResults result = decompiler.decompileFunction(fn, 30, monitor);
                out.println("\n/* Address: " + fn.getEntryPoint() + " */");
                if (result.decompileCompleted() && result.getDecompiledFunction() != null) {
                    out.println(result.getDecompiledFunction().getC());
                    exported++;
                } else {
                    out.println("/* Function could not be decompiled. */");
                    failed++;
                }
            }
        } finally { decompiler.dispose(); }
        Files.writeString(Path.of(args[0] + ".json"), "{\"exported\":" + exported + ",\"failed\":" + failed +
            ",\"analysis_timed_out\":" + analysisTimeoutOccurred() + "}");
    }
}
