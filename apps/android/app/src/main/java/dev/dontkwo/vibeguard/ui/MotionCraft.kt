package dev.dontkwo.vibeguard.ui

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.blur
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import kotlinx.coroutines.delay

enum class MotionTier(val durationMs: Int) {
    FREQUENT(85),
    OCCASIONAL(170),
    RARE(250),
}

@Composable
fun ConfirmPulseBox(
    confirmed: Boolean,
    onResetPulse: () -> Unit,
    modifier: Modifier = Modifier,
    content: @Composable BoxScope.() -> Unit,
) {
    val haptic = LocalHapticFeedback.current
    val scale by animateFloatAsState(
        targetValue = if (confirmed) 1.04f else 1.0f,
        animationSpec = spring(stiffness = Spring.StiffnessMediumLow, dampingRatio = Spring.DampingRatioMediumBouncy),
        label = "pulseConfirm",
    )
    LaunchedEffect(confirmed) {
        if (confirmed) {
            haptic.performHapticFeedback(HapticFeedbackType.LongPress)
            delay(260)
            onResetPulse()
        }
    }
    Box(
        modifier = modifier
            .scale(scale)
            .sizeIn(minWidth = MotionThemeTokens.MinTouchTarget, minHeight = MotionThemeTokens.MinTouchTarget),
        content = content,
    )
}

@Composable
fun ExpandMorphSection(
    expanded: Boolean,
    modifier: Modifier = Modifier,
    content: @Composable () -> Unit,
) {
    Box(modifier = modifier.animateContentSize(animationSpec = spring(stiffness = Spring.StiffnessMedium))) {
        AnimatedVisibility(
            visible = expanded,
            enter = expandVertically(tween(MotionTier.OCCASIONAL.durationMs)) + fadeIn(tween(MotionTier.FREQUENT.durationMs)),
            exit = shrinkVertically(tween(MotionTier.FREQUENT.durationMs)) + fadeOut(tween(MotionTier.FREQUENT.durationMs)),
        ) {
            content()
        }
    }
}

@Composable
fun BlurredIconCrossfade(
    active: Boolean,
    activeIcon: @Composable () -> Unit,
    idleIcon: @Composable () -> Unit,
) {
    AnimatedContent(
        targetState = active,
        transitionSpec = {
            fadeIn(tween(MotionTier.FREQUENT.durationMs)) togetherWith fadeOut(tween(MotionTier.FREQUENT.durationMs))
        },
        label = "iconBlurMorph",
    ) { isActive ->
        Box(modifier = Modifier.blur(if (isActive == active) MotionThemeTokens.BlurActive else MotionThemeTokens.BlurInactive)) {
            if (isActive) activeIcon() else idleIcon()
        }
    }
}

@Composable
fun FocusStageScrim(
    visible: Boolean,
    scrimColor: Color,
    onDismiss: () -> Unit,
    content: @Composable BoxScope.() -> Unit,
) {
    if (visible) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(scrimColor)
                .clickable(onClick = onDismiss),
            content = content,
        )
    }
}
