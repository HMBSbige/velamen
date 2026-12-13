using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using Avalonia.Rendering.Composition;
using Avalonia.Rendering.SceneGraph;
using Avalonia.Skia;
using Avalonia.Threading;

namespace Velamen.Samples.AvaloniaProbe;

/// <summary>The first frame is the rendered composition batch that contains this control's custom drawing.</summary>
public sealed class FrameProbe : Control
{
    private int _reported;

    public override void Render(DrawingContext context) => context.Custom(new DrawOperation(new Rect(Bounds.Size), this));

    private void OnDrawn(Renderer renderer)
    {
        if (Interlocked.Exchange(ref _reported, 1) != 0)
            return;

        Dispatcher.UIThread.Post(async () =>
        {
            if (ElementComposition.GetElementVisual(this) is { } visual)
                await visual.Compositor.RequestCompositionBatchCommitAsync().Rendered;
            Probe.Finish(renderer);
        }, DispatcherPriority.Background);
    }

    private sealed class DrawOperation(Rect bounds, FrameProbe owner) : ICustomDrawOperation
    {
        public Rect Bounds => bounds;

        public void Render(ImmediateDrawingContext context)
        {
            context.FillRectangle(Brushes.CornflowerBlue, bounds);
            var skia = context.TryGetFeature<ISkiaSharpApiLeaseFeature>();
            bool? gpu = null;
            if (skia is not null)
            {
                using var lease = skia.Lease();
                gpu = lease.GrContext is not null;
            }

            owner.OnDrawn(new Renderer(skia is not null, gpu));
        }

        public bool HitTest(Point p) => false;

        public bool Equals(ICustomDrawOperation? other) => ReferenceEquals(this, other);

        public void Dispose()
        {
        }
    }
}

public sealed record Renderer(bool Skia, bool? Gpu);
