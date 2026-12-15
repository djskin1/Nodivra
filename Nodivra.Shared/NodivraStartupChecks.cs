
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace Nodivra.Shared;

public static class NodivraStartupChecks
{
    public static IServiceCollection AddNodivraStartupCheck(
        this IServiceCollection services,
        Func<IServiceProvider, CancellationToken, Task> check)
    {
        services.AddSingleton<IHostedService>(
            provider =>
                new StartupCheck(
                    provider,
                    check));

        return services;
    }

    private sealed class StartupCheck
        : IHostedLifecycleService
    {
        private readonly IServiceProvider _services;

        private readonly Func<
            IServiceProvider,
            CancellationToken,
            Task> _check;

        public StartupCheck(
            IServiceProvider services,
            Func<IServiceProvider, CancellationToken, Task> check)
        {
            _services = services;
            _check = check;
        }

        public Task StartingAsync(
            CancellationToken cancellationToken)
        {
            return _check(
                _services,
                cancellationToken);
        }

        public Task StartAsync(
            CancellationToken cancellationToken)
        {
            return Task.CompletedTask;
        }

        public Task StartedAsync(
            CancellationToken cancellationToken)
        {
            return Task.CompletedTask;
        }

        public Task StoppingAsync(
            CancellationToken cancellationToken)
        {
            return Task.CompletedTask;
        }

        public Task StopAsync(
            CancellationToken cancellationToken)
        {
            return Task.CompletedTask;
        }

        public Task StoppedAsync(
            CancellationToken cancellationToken)
        {
            return Task.CompletedTask;
        }
    }
}
