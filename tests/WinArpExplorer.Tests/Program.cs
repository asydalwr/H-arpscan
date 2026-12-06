using System.Reflection;
using WinArpExplorer.Tests;

var testTypes = Assembly.GetExecutingAssembly()
    .GetTypes()
    .Where(t => !t.IsAbstract && t.GetMethods().Any(m => m.GetCustomAttribute<FactAttribute>() is not null));

int total = 0, passed = 0, failed = 0;

foreach (Type type in testTypes)
{
    object? instance = Activator.CreateInstance(type);
    foreach (MethodInfo method in type.GetMethods().Where(m => m.GetCustomAttribute<FactAttribute>() is not null))
    {
        total++;
        try
        {
            object? ret = method.Invoke(instance, null);
            if (ret is Task task)
            {
                await task;
            }
            passed++;
            Console.WriteLine($"[PASS] {type.Name}.{method.Name}");
        }
        catch (TargetInvocationException tie) when (tie.InnerException is not null)
        {
            failed++;
            Console.Error.WriteLine($"[FAIL] {type.Name}.{method.Name}: {tie.InnerException.Message}");
        }
        catch (Exception ex)
        {
            failed++;
            Console.Error.WriteLine($"[FAIL] {type.Name}.{method.Name}: {ex.Message}");
        }
    }
}

Console.WriteLine($"\nTest Summary: {passed}/{total} passed, {failed} failed.");
return failed == 0 ? 0 : 1;
