import { Suspense } from "react";
import { RouterProvider } from "react-router-dom";
import { AppProviders } from "@/app/providers";
import { router } from "@/app/router";
import { AppLoadingScreen } from "@/components/feedback";

export function App() {
  return (
    <AppProviders>
      <Suspense fallback={<AppLoadingScreen />}>
        <RouterProvider router={router} />
      </Suspense>
    </AppProviders>
  );
}

export default App;
