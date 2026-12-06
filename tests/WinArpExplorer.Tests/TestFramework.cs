namespace WinArpExplorer.Tests;

[AttributeUsage(AttributeTargets.Method)]
public sealed class FactAttribute : Attribute { }

public sealed class AssertionException : Exception
{
    public AssertionException(string message) : base(message) { }
}

public static class Assert
{
    public static void True(bool condition, string? message = null)
    {
        if (!condition)
            throw new AssertionException(message ?? "Expected condition to be true, but was false.");
    }

    public static void False(bool condition, string? message = null)
    {
        if (condition)
            throw new AssertionException(message ?? "Expected condition to be false, but was true.");
    }

    public static void Equal<T>(T expected, T actual, string? message = null)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
            throw new AssertionException(message ?? $"Expected <{expected}>, actual <{actual}>.");
    }

    public static void Contains(string expectedSubstring, string actualString)
    {
        if (actualString is null || !actualString.Contains(expectedSubstring, StringComparison.Ordinal))
            throw new AssertionException($"Expected string containing '{expectedSubstring}', actual '{actualString}'.");
    }

    public static void NotNull(object? obj, string? message = null)
    {
        if (obj is null)
            throw new AssertionException(message ?? "Expected non-null reference.");
    }

    public static void Null(object? obj, string? message = null)
    {
        if (obj is not null)
            throw new AssertionException(message ?? $"Expected null reference, got {obj}.");
    }

    public static T Throws<T>(Action action) where T : Exception
    {
        try
        {
            action();
        }
        catch (T ex)
        {
            return ex;
        }
        catch (Exception ex)
        {
            throw new AssertionException($"Expected exception {typeof(T).Name}, got {ex.GetType().Name}: {ex.Message}");
        }

        throw new AssertionException($"Expected exception {typeof(T).Name}, but no exception was thrown.");
    }

    public static async Task<T> ThrowsAsync<T>(Func<Task> action) where T : Exception
    {
        try
        {
            await action();
        }
        catch (T ex)
        {
            return ex;
        }
        catch (Exception ex)
        {
            throw new AssertionException($"Expected exception {typeof(T).Name}, got {ex.GetType().Name}: {ex.Message}");
        }

        throw new AssertionException($"Expected exception {typeof(T).Name}, but no exception was thrown.");
    }
}
