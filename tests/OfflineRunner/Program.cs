using System.Reflection;
using System.Text.Json;
using Xunit;

// Executes this suite's Fact/InlineData cases in-process when VSTest cannot monitor its parent on Windows.
// Assertions are still the real xUnit assertions. This does not emulate PostgreSQL or execute Redis Lua.
var assembly = typeof(AuthCenter.Tests.AccountSecurityTests).Assembly;
var results = new List<object>();
var failed = 0;
foreach (var type in assembly.GetTypes().Where(t => t.IsClass && t.IsPublic).OrderBy(t => t.FullName))
foreach (var method in type.GetMethods().Where(m => m.GetCustomAttribute<FactAttribute>() is not null).OrderBy(m => m.Name))
{
    var attribute = method.GetCustomAttribute<FactAttribute>()!;
    var rows = method.GetCustomAttributes<InlineDataAttribute>().SelectMany(a => a.GetData(method))
        .Select(row => row ?? new object[method.GetParameters().Length]).ToArray();
    if (method.GetCustomAttribute<TheoryAttribute>() is not null && rows.Length == 0)
        throw new NotSupportedException($"Offline runner requires InlineData: {type.Name}.{method.Name}");
    foreach (var row in rows.Length == 0 ? new[] { Array.Empty<object>() } : rows)
    {
        var name = $"{type.Name}.{method.Name}({string.Join(',', row.Select(v => v?.ToString() ?? "null"))})";
        if (!string.IsNullOrEmpty(attribute.Skip))
        {
            results.Add(new { name, status = "skipped", error = attribute.Skip });
            continue;
        }
        object? instance = null;
        try
        {
            instance = Activator.CreateInstance(type);
            var returned = method.Invoke(instance, row);
            if (returned is Task task) await task;
            else if (returned is ValueTask valueTask) await valueTask;
            Console.WriteLine("PASS " + name);
            results.Add(new { name, status = "passed", error = (string?)null });
        }
        catch (Exception exception)
        {
            var error = exception is TargetInvocationException { InnerException: not null } invocation ? invocation.InnerException : exception;
            failed++;
            Console.WriteLine("FAIL " + name + Environment.NewLine + error);
            results.Add(new { name, status = "failed", error = error!.ToString() });
        }
        finally
        {
            if (instance is IAsyncDisposable asyncDisposable) await asyncDisposable.DisposeAsync();
            else if (instance is IDisposable disposable) disposable.Dispose();
        }
    }
}
var output = Path.GetFullPath(args.FirstOrDefault() ?? "tests/offline-test-results.json");
Directory.CreateDirectory(Path.GetDirectoryName(output)!);
await File.WriteAllTextAsync(output, JsonSerializer.Serialize(new { total = results.Count, failed, results }, new JsonSerializerOptions { WriteIndented = true }));
Console.WriteLine($"TOTAL {results.Count}, FAILED {failed}; {output}");
return failed == 0 ? 0 : 1;
