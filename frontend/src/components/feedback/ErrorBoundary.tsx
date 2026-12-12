import { Component, type ErrorInfo, type ReactNode } from "react";
import { AlertOctagon, RotateCcw } from "lucide-react";
import { Button } from "@/components/ui/Button";

interface ErrorBoundaryProps {
  children: ReactNode;
  fallback?: ReactNode;
  onReset?: () => void;
}

interface ErrorBoundaryState {
  hasError: boolean;
}

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  state: ErrorBoundaryState = { hasError: false };

  static getDerivedStateFromError(): ErrorBoundaryState {
    return { hasError: true };
  }

  componentDidCatch(_error: Error, _errorInfo: ErrorInfo): void {
    // Intentionally omit logging sensitive user state or stack traces to browser storage.
  }

  private handleReset = () => {
    this.setState({ hasError: false });
    this.props.onReset?.();
  };

  render(): ReactNode {
    if (this.state.hasError) {
      if (this.props.fallback) {
        return this.props.fallback;
      }

      return (
        <div
          role="alert"
          className="flex min-h-[280px] flex-col items-center justify-center rounded-xl border border-red-200 bg-surface p-8 text-center shadow-card"
        >
          <div className="mb-3 rounded-full bg-red-100 p-3 text-red-700">
            <AlertOctagon className="h-6 w-6" aria-hidden="true" />
          </div>
          <h2 className="text-base font-semibold text-slate-900">
            Something went wrong in this view
          </h2>
          <p className="mt-1 max-w-md text-sm text-slate-600">
            An unexpected rendering error occurred. Try reloading this section or returning home.
          </p>
          <div className="mt-4">
            <Button
              variant="primary"
              size="sm"
              onClick={this.handleReset}
              leftIcon={<RotateCcw className="h-4 w-4" />}
            >
              Try Again
            </Button>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
